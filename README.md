# dpop-proof-check

Check OAuth DPoP request transcripts offline.

[![Checks](https://github.com/bde-labs/dpop-proof-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/dpop-proof-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run this from a source checkout to use the synthetic sample files:

```sh
uvx --from git+https://github.com/bde-labs/dpop-proof-check dpop-proof-check --settings samples/settings.json samples/clean.jsonl
pipx install git+https://github.com/bde-labs/dpop-proof-check
python3 -B -m dpop_proof_check --settings samples/settings.json samples/clean.jsonl
```

The clean sample prints no findings and exits 0.

An offline, read-only checker for synthetic OAuth DPoP request transcripts. It uses only the Python 3.9+ standard library. It verifies ES256 signatures; other allowed asymmetric algorithms produce a warning because their signatures cannot be verified.

Run from this directory:

```sh
python3 -B -m dpop_proof_check --settings samples/settings.json samples/clean.jsonl
bash check
```

Settings are a JSON object with exactly these fields: `now` (nonnegative integer), `iat_window` (object with nonnegative integer `past` and `future`), `allowed_algs` (nonempty list of printable ASCII tokens), `jti_scope` (`per_uri` or `global`), `jti_ttl` and `jti_min_bits` (nonnegative integers), `reject_cert_members` (boolean), `server_nonce` (null or printable ASCII token), and `scheme_policy` (`dpop_only` or `dpop_and_bearer`). Times and TTL are in seconds.

Each nonblank JSONL line is an object with exactly `id`, `method`, `url`, `headers`, `at`, `endpoint`, `token_binding`, and `stated`. IDs are unique; methods are uppercase HTTP tokens. Headers are ordered `[name, value]` pairs. `at` is a nonnegative evaluation time or null to use `now`; `endpoint` is `token` or `resource`; `token_binding` is null or an object containing `jkt`. `stated` contains boolean `accepted` and `error`, which is null, `invalid_dpop_proof`, `invalid_token`, or `use_dpop_nonce`.

Findings contain the request ID, check ID, severity, and expected versus stated behavior. Check IDs are `proof-shape`, `signature-and-binding`, `unsupported-alg`, `request-match`, `freshness-and-replay`, and `scheme-and-verdict`. Exit 0 means no errors, including warnings or informational findings; exit 1 means at least one error; exit 2 means invalid input or command line. Invalid input produces an error on stderr without partial findings.

The clean samples use public examples from RFC 9449 Figures 5, 7, and 13. Tests also use the public RFC 7638 Section 3.1 RSA thumbprint example. The bad samples and test keys are synthetic and do not represent real credentials.

A proof header may use `crit` only for names this checker supports. The only supported name is `b64` (RFC 7797), and `b64` must be `true`. `crit` must be a non-empty list of distinct names, and each name must also be in the header (RFC 7515 section 4.1.11). Any other `crit` value is a `proof-shape` error.


## Contributing

Report bugs or propose changes in [issues](https://github.com/bde-labs/dpop-proof-check/issues). Discuss ideas in [Discussions](https://github.com/bde-labs/dpop-proof-check/discussions).
