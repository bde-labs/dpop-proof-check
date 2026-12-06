from __future__ import annotations

import math
import re
from .crypto import b64url_decode_strict, compute_ath, jwk_thumbprint, verify_es256_jws
from .models import parse_json, InputError
from .uri import normalize_htu

ALGS = {'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'}
PRIVATE = {'d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'}
CERT = {'x5c', 'x5u', 'x5t', 'x5t#S256'}
# Critical header names this checker understands. RFC 7797 b64 is the only
# one; b64 false is still rejected by its own check.
SUPPORTED_CRIT = {'b64'}


def _is_numeric_date(value):
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _crit_ok(header):
    # RFC 7515 section 4.1.11: crit is a non-empty list of distinct names,
    # and each name must also appear in the header.
    crit = header['crit']
    return (isinstance(crit, list) and bool(crit)
            and all(isinstance(name, str) and name in SUPPORTED_CRIT and name in header for name in crit)
            and len(set(crit)) == len(crit))


def _bits(jti):
    if re.fullmatch(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}', jti):
        return 122
    if re.fullmatch(r'[0-9a-fA-F]+', jti):
        return len(jti) * 4
    if re.fullmatch(r'[A-Za-z0-9_-]+={0,2}', jti):
        return len(jti.rstrip('=')) * 6
    return len(jti) * 6


def check_requests(settings, requests):
    findings, seen = [], {}
    for request in requests:
        errors = {'proof': False, 'token': False, 'nonce': False}
        unsupported = False
        def emit(check, severity, message, bucket=None):
            findings.append((request['id'], check, severity, message))
            if bucket:
                errors[bucket] = True
        dpop = [v for n, v in request['headers'] if n.lower() == 'dpop']
        auth = [v for n, v in request['headers'] if n.lower() == 'authorization']
        binding = request['token_binding']
        token = None
        run = False
        if request['endpoint'] == 'token':
            if dpop:
                run = True
            elif binding is not None or settings['scheme_policy'] == 'dpop_only':
                emit('scheme-and-verdict', 'error', 'expected DPoP proof; none stated', 'proof')
        else:
            match = re.fullmatch(r'([A-Za-z]+)[ ]+([A-Za-z0-9._~+/-]+=*)', auth[0]) if len(auth) == 1 else None
            if not match or match.group(1).lower() not in ('bearer', 'dpop'):
                emit('scheme-and-verdict', 'error', 'expected valid credentials; missing or invalid', 'token')
            elif match.group(1).lower() == 'bearer':
                if binding is not None or settings['scheme_policy'] == 'dpop_only' or dpop:
                    emit('scheme-and-verdict', 'error', 'expected permitted bearer credentials; incompatible credentials stated', 'token')
            else:
                token = match.group(2)
                if binding is None:
                    emit('signature-and-binding', 'error', 'expected token binding; none stated', 'token')
                if not dpop:
                    emit('proof-shape', 'error', 'expected DPoP proof; none stated', 'proof')
                else:
                    run = True
        if run:
            header = payload = None
            if len(dpop) != 1:
                emit('proof-shape', 'error', 'expected one DPoP header; multiple stated', 'proof')
            else:
                try:
                    if not re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', dpop[0]):
                        raise ValueError('invalid compact JWS')
                    h, p, sig = dpop[0].split('.')
                    header = parse_json(b64url_decode_strict(h).decode('utf-8'))
                    payload = parse_json(b64url_decode_strict(p).decode('utf-8'))
                    b64url_decode_strict(sig)
                    if not isinstance(header, dict) or not isinstance(payload, dict):
                        raise ValueError('invalid objects')
                except (ValueError, UnicodeError, InputError):
                    header = payload = None
                    emit('proof-shape', 'error', 'expected compact JWS objects; invalid proof stated', 'proof')
            if header is not None:
                if header.get('typ') != 'dpop+jwt':
                    emit('proof-shape', 'error', 'expected typ dpop+jwt; different typ stated', 'proof')
                if 'crit' in header and not _crit_ok(header):
                    emit('proof-shape', 'error', 'expected no unsupported critical headers; crit stated', 'proof')
                if 'b64' in header and header.get('b64') is not True:
                    emit('proof-shape', 'error', 'expected base64url encoded payload; invalid b64 stated', 'proof')
                alg = header.get('alg')
                if not isinstance(alg, str) or alg not in ALGS:
                    emit('proof-shape', 'error', 'expected registered asymmetric alg; invalid alg stated', 'proof')
                elif alg not in settings['allowed_algs']:
                    emit('proof-shape', 'error', 'expected allowed alg; disallowed alg stated', 'proof')
                elif alg != 'ES256':
                    unsupported = True
                    emit('unsupported-alg', 'warn', 'expected verifiable signature; unsupported alg stated')
                jwk = header.get('jwk')
                valid_jwk = isinstance(jwk, dict) and isinstance(jwk.get('kty'), str)
                if not valid_jwk:
                    emit('proof-shape', 'error', 'expected public JWK; invalid JWK stated', 'proof')
                else:
                    if PRIVATE.intersection(jwk):
                        emit('proof-shape', 'error', 'expected public JWK; private member stated', 'proof')
                    if CERT.intersection(jwk):
                        reject = settings['reject_cert_members']
                        emit('proof-shape', 'error' if reject else 'warn', 'expected JWK without certificate members; certificate member stated', 'proof' if reject else None)
                for name in ('jti', 'htm', 'htu'):
                    if not isinstance(payload.get(name), str) or not payload[name]:
                        emit('proof-shape', 'error', 'expected non-empty ' + name + '; invalid claim stated', 'proof')
                iat = payload.get('iat')
                if not _is_numeric_date(iat):
                    emit('proof-shape', 'error', 'expected numeric iat; invalid claim stated', 'proof')
                jti = payload.get('jti')
                if isinstance(jti, str) and jti and _bits(jti) < settings['jti_min_bits']:
                    emit('proof-shape', 'warn', 'expected sufficient jti entropy; short jti stated')
                if valid_jwk:
                    if alg == 'ES256' and not verify_es256_jws(jwk, h, p, sig):
                        emit('signature-and-binding', 'error', 'expected valid signature; invalid signature stated', 'proof')
                    try:
                        thumb = jwk_thumbprint(jwk)
                        if binding is not None and thumb != binding['jkt']:
                            emit('signature-and-binding', 'error', 'expected matching token binding; different binding stated', 'token')
                    except ValueError:
                        emit('signature-and-binding', 'error', 'expected valid JWK thumbprint; invalid JWK stated', 'proof')
                if token is not None and payload.get('ath') != compute_ath(token):
                    emit('signature-and-binding', 'error', 'expected matching ath; different ath stated', 'proof')
                if payload.get('htm') != request['method']:
                    emit('request-match', 'error', 'expected matching method; different htm stated', 'proof')
                htu = payload.get('htu')
                try:
                    matches = isinstance(htu, str) and normalize_htu(htu) == request['normalized_url']
                except ValueError:
                    matches = False
                if not matches:
                    emit('request-match', 'error', 'expected matching URI; invalid or different htu stated', 'proof')
                now = request['at'] if request['at'] is not None else settings['now']
                if _is_numeric_date(iat) and not now - settings['iat_window']['past'] <= iat <= now + settings['iat_window']['future']:
                    emit('freshness-and-replay', 'error', 'expected fresh iat; stale or future iat stated', 'proof')
                if settings['server_nonce'] is not None and payload.get('nonce') != settings['server_nonce']:
                    emit('freshness-and-replay', 'error', 'expected server nonce; different nonce stated', 'nonce')
                if isinstance(jti, str) and jti:
                    key = (request['normalized_url'] if settings['jti_scope'] == 'per_uri' else None, jti)
                    history = seen.setdefault(key, [])
                    if any(abs(now - previous) <= settings['jti_ttl'] for previous in history):
                        emit('freshness-and-replay', 'error', 'expected unused jti; replay stated', 'proof')
                    elif not any(errors.values()) and not unsupported:
                        history.append(now)
        has_error = any(errors.values())
        stated = request['stated']
        if unsupported and not has_error:
            if stated['accepted']:
                emit('scheme-and-verdict', 'warn', 'expected unverified verdict; accepted stated')
        else:
            accepted = not has_error
            expected = None if accepted else ('invalid_dpop_proof' if errors['proof'] else 'invalid_token' if errors['token'] else 'use_dpop_nonce')
            if stated['accepted'] != accepted:
                emit('scheme-and-verdict', 'error', 'expected ' + ('accepted' if accepted else 'rejected') + '; different verdict stated')
            elif stated['error'] != expected:
                emit('scheme-and-verdict', 'info', 'expected error ' + str(expected) + '; different error stated')
    return findings
