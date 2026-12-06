from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

from dpop_proof_check.checker import check_requests
from dpop_proof_check.crypto import G, N, _mul, b64url_encode, b64url_decode_strict, compute_ath, jwk_thumbprint, verify_es256_jws
from dpop_proof_check.models import InputError, parse_json, validate_requests, validate_settings
from dpop_proof_check.uri import normalize_htu

ROOT = Path(__file__).resolve().parent.parent
SETTINGS = json.loads((ROOT / 'samples/settings.json').read_text())
CLEAN = [json.loads(line) for line in (ROOT / 'samples/clean.jsonl').read_text().splitlines()]
BAD = [json.loads(line) for line in (ROOT / 'samples/bad.jsonl').read_text().splitlines()]
ACCESS_VALUE = 'Kz~8mXK1EalYznwH-' + 'LC-1fBAo.4Ljp~zsPE_NeO.gxU'


def proof(payload=None, header=None):
    # A synthetic key exists only in memory for tests.
    private = 12345
    x, y = _mul(private, G)
    jwk = {'kty': 'EC', 'crv': 'P-256', 'x': b64url_encode(x.to_bytes(32, 'big')), 'y': b64url_encode(y.to_bytes(32, 'big'))}
    h = {'typ': 'dpop+jwt', 'alg': 'ES256', 'jwk': jwk}
    h.update(header or {})
    p = {'jti': 'syntheticJti1234', 'htm': 'POST', 'htu': 'https://server.example.com/token', 'iat': 1562262620}
    p.update(payload or {})
    enc = lambda v: b64url_encode(json.dumps(v, separators=(',', ':')).encode())
    message = enc(h) + '.' + enc(p)
    z = int.from_bytes(hashlib.sha256(message.encode()).digest(), 'big')
    nonce = 98765
    r = _mul(nonce, G)[0] % N
    s = (pow(nonce, -1, N) * (z + r * private)) % N
    return message + '.' + b64url_encode(r.to_bytes(32, 'big') + s.to_bytes(32, 'big')), jwk


def run(rows, settings=None):
    return check_requests(copy.deepcopy(settings or SETTINGS), validate_requests('\n'.join(json.dumps(r) for r in rows)))


def row(p=None):
    r = copy.deepcopy(CLEAN[0]); r['headers'] = [['DPoP', p or proof()[0]]]; return r


def contains(findings, check, severity='error'):
    return any(f[1:3] == (check, severity) for f in findings)


class Tests(unittest.TestCase):
    def test_rfc9449_figure5_signature_verifies(self):
        h, p, s = CLEAN[0]['headers'][0][1].split('.')
        self.assertTrue(verify_es256_jws(parse_json(b64url_decode_strict(h))['jwk'], h, p, s))

    def test_tampered_signature_fails(self):
        self.assertTrue(contains(run([BAD[0]]), 'signature-and-binding'))

    def test_ath_rfc_example(self):
        self.assertEqual(compute_ath(ACCESS_VALUE), 'fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo')

    def test_jkt_ec_rfc9449(self):
        h = CLEAN[0]['headers'][0][1].split('.')[0]
        self.assertEqual(jwk_thumbprint(parse_json(b64url_decode_strict(h))['jwk']), '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I')

    def test_jkt_rsa_rfc7638(self):
        n = '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw'
        self.assertEqual(jwk_thumbprint({'kty':'RSA','e':'AQAB','n':n}), 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs')

    def test_private_member_in_jwk_rejected(self):
        self.assertTrue(contains(run([BAD[1]]), 'proof-shape'))

    def test_cert_members_policy(self):
        self.assertTrue(contains(run([BAD[2]]), 'proof-shape'))
        s = dict(SETTINGS, reject_cert_members=False)
        self.assertTrue(contains(run([BAD[2]], s), 'proof-shape', 'warn'))
        self.assertFalse(contains(run([BAD[2]], s), 'proof-shape'))

    def test_bound_token_as_bearer_rejected(self):
        self.assertTrue(contains(run([BAD[3]]), 'scheme-and-verdict'))

    def test_htu_normalization_and_query_ignored(self):
        self.assertEqual(normalize_htu('HTTPS://Ex%61MPLE.com:00443/a/../b?x#y', allow_query_or_fragment=True), 'https://example.com/b')
        self.assertEqual(normalize_htu('https://Ex%2f%41MPLE.com/'), 'https://ex%2Fample.com/')
        for uri in ['https://x:0/', 'https://x:１２/', 'https://x/%ZZ', 'https://x/\n', 'https://a:b:c/', 'https://[bad]/']:
            with self.assertRaises(ValueError): normalize_htu(uri)

    def test_iat_window_edges(self):
        for iat in (1562262320, 1562262920, 1562262620.0, 1562262620.5, 1562262320.0, 1562262920.0):
            self.assertEqual(run([row(proof({'iat':iat})[0])]), [])
        for iat in (1562262319, 1562262319.5, 1562262920.5, 10 ** 1000, -(10 ** 1000)):
            self.assertTrue(contains(run([row(proof({'iat':iat})[0])]), 'freshness-and-replay'))
        for bad_iat in (True, False, '1562262620'):
            self.assertTrue(contains(run([row(proof({'iat':bad_iat})[0])]), 'proof-shape'))

    def test_jti_replay_per_uri_vs_global(self):
        a = row(); b = row(proof({'htu':'https://server.example.com/other'})[0]); b['id']='b'; b['url']='https://server.example.com/other'
        self.assertFalse(contains(run([a,b]), 'freshness-and-replay'))
        self.assertTrue(contains(run([a,b], dict(SETTINGS,jti_scope='global')), 'freshness-and-replay'))
        invalid = row(proof({'htm': 'GET'})[0]); invalid['id'] = 'invalid'; invalid['stated'] = {'accepted': False, 'error': 'invalid_dpop_proof'}
        valid = row(); valid['id'] = 'valid'
        found = run([invalid, valid])
        self.assertFalse(any(f[0] == 'valid' and f[1] == 'freshness-and-replay' for f in found))

    def test_jti_96_bits_rfc_example(self):
        self.assertEqual(run([CLEAN[0]]), [])

    def test_duplicate_dpop_header(self):
        r=row(); r['headers'] *= 2
        self.assertTrue(contains(run([r]), 'proof-shape'))

    def cli(self, *args, input_text=None):
        return subprocess.run([sys.executable, '-B', '-m', 'dpop_proof_check', *args], cwd=str(ROOT), input=input_text, capture_output=True, text=True)

    def test_cli_clean_sample_exit_0(self):
        p=self.cli('--settings','samples/settings.json','samples/clean.jsonl'); self.assertEqual((p.returncode,p.stdout),(0,''))
        r = copy.deepcopy(CLEAN[0]); r['headers'].append(['X-Note', 'before\u2028after'])
        p = self.cli('--settings', 'samples/settings.json', '/dev/stdin', input_text=json.dumps(r, ensure_ascii=False) + '\n')
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, '', ''))

    def test_cli_bad_sample_exit_1(self):
        p=self.cli('--settings','samples/settings.json','samples/bad.jsonl'); self.assertEqual(p.returncode,1); self.assertEqual(len(p.stdout.splitlines()),20)

    def test_cli_missing_settings_option_exit_2(self):
        p=self.cli('samples/clean.jsonl'); self.assertEqual((p.returncode,p.stdout),(2,''))

    def test_cli_missing_requests_arg_exit_2(self):
        p=self.cli('--settings','samples/settings.json'); self.assertEqual((p.returncode,p.stdout),(2,''))

    def test_cli_unknown_flag_exit_2(self):
        for args in (('--settings','samples/settings.json','--unknown','samples/clean.jsonl'), ('--sett','samples/settings.json','samples/clean.jsonl')):
            p=self.cli(*args); self.assertEqual((p.returncode,p.stdout),(2,'')); self.assertTrue(p.stderr)

    def test_cli_malformed_inputs_exit_2(self):
        cases = [(('--settings','samples/settings.json','missing'), None),
                 (('--settings','/dev/stdin','samples/clean.jsonl'), '{"now":1,"now":2}'),
                 (('--settings','/dev/stdin','samples/clean.jsonl'), json.dumps(dict(SETTINGS, unknown=1)))]
        r = copy.deepcopy(CLEAN[0]); text = json.dumps(r)
        cases.append((('--settings','samples/settings.json','/dev/stdin'), text + '\n' + text))
        for url in ('https://bad:abc/', 'https://example.com/path?x=%zz',
                    'https://example.com/path#%zz', 'https://[fe80::1%eth0]/',
                    'https://[fe80::1%25eth0]/'):
            r['url'] = url
            cases.append((('--settings','samples/settings.json','/dev/stdin'), json.dumps(r)))
        for args, input_text in cases:
            with self.subTest(args=args, input_text=input_text):
                p = self.cli(*args, input_text=input_text)
                self.assertEqual((p.returncode, p.stdout), (2, ''))
                self.assertTrue(p.stderr)

    def test_empty_transcript_exit_0(self):
        self.assertEqual(check_requests(SETTINGS, validate_requests(' \n')), [])

    def test_proof_shape_invalid_compact_jws_typ_and_missing_claims(self):
        for p in ('abc', proof(header={'typ':'JWT'})[0], proof(header={'b64': False, 'crit': ['b64']})[0], proof(header={'crit': ['ext']})[0], proof(payload={'iat':None})[0]):
            self.assertTrue(contains(run([row(p)]), 'proof-shape'))

    def test_crit_b64_true_supported(self):
        p, _ = proof(header={'b64': True, 'crit': ['b64']})
        self.assertEqual(run([row(p)]), [])

    def test_crit_unsupported_or_malformed_rejected(self):
        for header in ({'b64': True, 'crit': ['b64', 'ext'], 'ext': 1}, {'crit': ['b64']},
                       {'b64': True, 'crit': []}, {'b64': True, 'crit': 'b64'},
                       {'b64': True, 'crit': ['b64', 'b64']}, {'crit': ['alg']}, {'b64': True, 'crit': [1]}):
            with self.subTest(header=header):
                self.assertTrue(contains(run([row(proof(header=header)[0])]), 'proof-shape'))

    def test_alg_none_symmetric_and_disallowed_rejected(self):
        for alg in ('none','HS256','RS256'):
            self.assertTrue(contains(run([row(proof(header={'alg':alg})[0])]), 'proof-shape'))

    def test_unsupported_alg_warns_never_passes(self):
        s=dict(SETTINGS,allowed_algs=['RS256']); r=row(proof(header={'alg':'RS256'})[0])
        f=run([r],s); self.assertTrue(contains(f,'unsupported-alg','warn')); self.assertTrue(contains(f,'scheme-and-verdict','warn'))
        r['stated']['accepted']=False
        self.assertFalse(any(x[1]=='scheme-and-verdict' for x in run([r],s)))

    def test_jti_short_warns_and_uuid_v4_passes(self):
        self.assertTrue(contains(run([row(proof({'jti':'abc'})[0])]),'proof-shape','warn'))
        self.assertFalse(contains(run([row(proof({'jti':'123e4567-e89b-42d3-a456-426614174000'})[0])]),'proof-shape','warn'))

    def test_jkt_mismatch_at_token_and_resource_and_unbound_dpop_token(self):
        a=row(); a['token_binding']={'jkt':'wrong'}
        b=copy.deepcopy(CLEAN[1]); b['token_binding']={'jkt':'wrong'}
        c=copy.deepcopy(CLEAN[1]); c['token_binding']=None
        for r in (a,b,c): self.assertTrue(contains(run([r]),'signature-and-binding'))

    def test_jwk_thumbprint_invalid_kty_and_missing_member_error(self):
        for jwk in ({'kty':'bad'}, {'kty':'EC'}, {'kty':'RSA','e':'a','n':'"'}, {'kty':'RSA','e':'AQAB','n':'!!!'}, {'kty':'OKP','crv':'Ed25519','x':'!!!'}):
            with self.assertRaises(ValueError): jwk_thumbprint(jwk)
        s = dict(SETTINGS, allowed_algs=['RS256'])
        bad_rsa = row(proof(header={'alg': 'RS256', 'jwk': {'kty': 'RSA', 'e': 'AQAB', 'n': '!!!'}})[0])
        self.assertTrue(contains(run([bad_rsa], s), 'signature-and-binding'))

    def test_htm_mismatch_and_htu_with_query_or_fragment_rejected(self):
        for payload in (
            {'htm': 'GET'},
            {'htm': ''},
            {'htm': None},
            {'htm': 123},
            {'htu': 'https://server.example.com/token?x'},
            {'htu': 'https://server.example.com/token#x'},
            {'htu': ''},
            {'htu': None},
            {'htu': 123},
        ):
            self.assertTrue(contains(run([row(proof(payload)[0])]), 'request-match'))
        for missing_key in ('htm', 'htu'):
            p_raw, _ = proof()
            h_b64, p_b64, _ = p_raw.split('.')
            header = parse_json(b64url_decode_strict(h_b64).decode('utf-8'))
            body = parse_json(b64url_decode_strict(p_b64).decode('utf-8'))
            del body[missing_key]
            enc = lambda v: b64url_encode(json.dumps(v, separators=(',', ':')).encode())
            msg = enc(header) + '.' + enc(body)
            z = int.from_bytes(hashlib.sha256(msg.encode()).digest(), 'big')
            r_val = _mul(98765, G)[0] % N
            s_val = (pow(98765, -1, N) * (z + r_val * 12345)) % N
            tok = msg + '.' + b64url_encode(r_val.to_bytes(32, 'big') + s_val.to_bytes(32, 'big'))
            found = run([row(tok)])
            self.assertTrue(contains(found, 'proof-shape'))
            self.assertTrue(contains(found, 'request-match'))

    def test_server_nonce_match_and_use_dpop_nonce_expected_error(self):
        s=dict(SETTINGS,server_nonce='nonce'); r=row(proof({'nonce':'nonce'})[0]); self.assertFalse(contains(run([r],s),'freshness-and-replay'))
        r=row(); r['stated']={'accepted':False,'error':'use_dpop_nonce'}; f=run([r],s)
        self.assertTrue(contains(f,'freshness-and-replay')); self.assertFalse(any(x[1]=='scheme-and-verdict' for x in f))

    def test_missing_dpop_proof_on_bound_token_grant_and_dpop_only_token(self):
        r=copy.deepcopy(BAD[4]); self.assertTrue(contains(run([r]),'scheme-and-verdict'))
        r['token_binding']=None; self.assertTrue(contains(run([r],dict(SETTINGS,scheme_policy='dpop_only')),'scheme-and-verdict'))

    def test_token_endpoint_ignores_basic_authorization_header(self):
        r=row(); r['headers'].append(['Authorization','Basic abc']); self.assertEqual(run([r]),[])

    def test_resource_orphan_dpop_duplicate_and_malformed_authorization_skip_proof(self):
        for headers in ([['DPoP','bad']], [['Authorization','DPoP x'],['Authorization','DPoP y'],['DPoP','bad']], [['Authorization','bad'],['DPoP','bad']]):
            r=copy.deepcopy(CLEAN[1]); r['headers']=headers; f=run([r]); self.assertTrue(contains(f,'scheme-and-verdict')); self.assertFalse(contains(f,'proof-shape'))

    def test_resource_dpop_scheme_missing_dpop_header(self):
        r=copy.deepcopy(CLEAN[1]); r['headers']=r['headers'][:1]; self.assertTrue(contains(run([r]),'proof-shape'))

    def test_unbound_bearer_policy_dpop_and_bearer_vs_dpop_only(self):
        r=copy.deepcopy(CLEAN[1]); r['token_binding']=None; r['headers']=[['Authorization','Bearer abc']]
        self.assertEqual(run([r]),[]); self.assertTrue(contains(run([r],dict(SETTINGS,scheme_policy='dpop_only')),'scheme-and-verdict'))

    def test_stated_error_mismatch_emits_info_exit_0(self):
        r=row(); r['stated']['error']='invalid_token'; f=run([r]); self.assertTrue(contains(f,'scheme-and-verdict','info')); self.assertFalse(any(x[2]=='error' for x in f))
