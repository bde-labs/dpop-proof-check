from __future__ import annotations

import json
import re
from .uri import normalize_htu


class InputError(ValueError):
    pass


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError('duplicate JSON key')
        result[key] = value
    return result


def parse_json(text):
    try:
        return json.loads(text, object_pairs_hook=_pairs, parse_constant=lambda x: (_ for _ in ()).throw(InputError('invalid JSON constant')))
    except (ValueError, RecursionError) as exc:
        raise InputError('invalid JSON: ' + str(exc)) from exc


def _keys(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise InputError('incorrect object fields')


def _integer(value):
    return type(value) is int and value >= 0


def _pattern(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def validate_settings(s):
    _keys(s, ('now', 'iat_window', 'allowed_algs', 'jti_scope', 'jti_ttl', 'jti_min_bits', 'reject_cert_members', 'server_nonce', 'scheme_policy'))
    _keys(s['iat_window'], ('past', 'future'))
    if not all(_integer(x) for x in (s['now'], s['iat_window']['past'], s['iat_window']['future'], s['jti_ttl'], s['jti_min_bits'])):
        raise InputError('invalid numeric setting')
    if not isinstance(s['allowed_algs'], list) or not s['allowed_algs'] or not all(_pattern(x, r'[\x21-\x7e]+') for x in s['allowed_algs']):
        raise InputError('invalid allowed algorithms')
    if s['jti_scope'] not in ('per_uri', 'global') or s['scheme_policy'] not in ('dpop_only', 'dpop_and_bearer') or type(s['reject_cert_members']) is not bool or (s['server_nonce'] is not None and not _pattern(s['server_nonce'], r'[\x21-\x7e]+')):
        raise InputError('invalid setting')
    return s


def validate_requests(lines):
    requests, ids = [], set()
    for line in lines.split('\n'):
        if not line.strip():
            continue
        r = parse_json(line)
        _keys(r, ('id', 'method', 'url', 'headers', 'at', 'endpoint', 'token_binding', 'stated'))
        if not _pattern(r['id'], r'[A-Za-z0-9._:/-]+') or r['id'] in ids or not _pattern(r['method'], r"[A-Z!#$%&'*+.^_`|~0-9-]+"):
            raise InputError('invalid or duplicate request identity')
        ids.add(r['id'])
        try:
            r['normalized_url'] = normalize_htu(r['url'], allow_query_or_fragment=True)
        except ValueError as exc:
            raise InputError('invalid request URL') from exc
        if not isinstance(r['headers'], list) or not all(isinstance(h, list) and len(h) == 2 and _pattern(h[0], r"[A-Za-z0-9!#$%&'*+.^_`|~-]+") and isinstance(h[1], str) for h in r['headers']):
            raise InputError('invalid headers')
        if (r['at'] is not None and not _integer(r['at'])) or r['endpoint'] not in ('token', 'resource'):
            raise InputError('invalid request')
        if r['token_binding'] is not None:
            _keys(r['token_binding'], ('jkt',))
            if not _pattern(r['token_binding']['jkt'], r'[A-Za-z0-9_-]+'):
                raise InputError('invalid token binding')
        _keys(r['stated'], ('accepted', 'error'))
        if type(r['stated']['accepted']) is not bool or r['stated']['error'] not in (None, 'invalid_dpop_proof', 'invalid_token', 'use_dpop_nonce'):
            raise InputError('invalid stated verdict')
        requests.append(r)
    return requests


def load_file(path):
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
    except (OSError, UnicodeError) as exc:
        raise InputError('cannot read input: ' + str(exc)) from exc
