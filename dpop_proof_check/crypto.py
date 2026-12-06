from __future__ import annotations

import base64
import hashlib
import json
import re

P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def b64url_decode_strict(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', value) or len(value) % 4 == 1:
        raise ValueError('invalid base64url')
    data = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
    if b64url_encode(data) != value:
        raise ValueError('non-canonical base64url')
    return data


def jwk_thumbprint(jwk: dict) -> str:
    members = {'EC': ('crv', 'kty', 'x', 'y'), 'RSA': ('e', 'kty', 'n'), 'OKP': ('crv', 'kty', 'x')}.get(jwk.get('kty'))
    if not members:
        raise ValueError('unsupported key type')
    result = {}
    for name in members:
        value = jwk.get(name)
        if not isinstance(value, str) or not value or any(c in '"\\' or ord(c) < 32 for c in value):
            raise ValueError('invalid key member')
        if name in ('x', 'y', 'n', 'e') and not b64url_decode_strict(value):
            raise ValueError('invalid key member encoding')
        result[name] = value
    try:
        encoded = json.dumps(result, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    except UnicodeError as exc:
        raise ValueError('invalid key member') from exc
    return b64url_encode(hashlib.sha256(encoded).digest())


def compute_ath(access_token: str) -> str:
    return b64url_encode(hashlib.sha256(access_token.encode('ascii')).digest())


def _add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x, y = left
    X, Y = right
    if x == X and (y + Y) % P == 0:
        return None
    if left == right:
        slope = (3 * x * x + A) * pow(2 * y, -1, P) % P
    else:
        slope = (Y - y) * pow((X - x) % P, -1, P) % P
    nx = (slope * slope - x - X) % P
    return nx, (slope * (x - nx) - y) % P


def _mul(k, point):
    result = None
    while k:
        if k & 1:
            result = _add(result, point)
        point = _add(point, point)
        k >>= 1
    return result


def verify_es256_raw(jwk: dict, message: bytes, signature: bytes) -> bool:
    try:
        if jwk.get('kty') != 'EC' or jwk.get('crv') != 'P-256':
            return False
        xb, yb = b64url_decode_strict(jwk['x']), b64url_decode_strict(jwk['y'])
        if len(xb) != 32 or len(yb) != 32 or len(signature) != 64:
            return False
        x, y = int.from_bytes(xb, 'big'), int.from_bytes(yb, 'big')
        if x >= P or y >= P or (y*y - x*x*x - A*x - B) % P:
            return False
        r, s = int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:], 'big')
        if not (1 <= r < N and 1 <= s < N):
            return False
        z = int.from_bytes(hashlib.sha256(message).digest(), 'big')
        w = pow(s, -1, N)
        point = _add(_mul(z*w % N, G), _mul(r*w % N, (x, y)))
        return point is not None and point[0] % N == r
    except (KeyError, ValueError, TypeError):
        return False


def verify_es256_jws(jwk: dict, header_b64: str, payload_b64: str, signature_b64: str) -> bool:
    try:
        return verify_es256_raw(jwk, (header_b64 + '.' + payload_b64).encode('ascii'), b64url_decode_strict(signature_b64))
    except (ValueError, UnicodeError):
        return False
