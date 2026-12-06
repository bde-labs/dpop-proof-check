from __future__ import annotations

import argparse
import sys
from .checker import check_requests
from .models import InputError, load_file, parse_json, validate_requests, validate_settings


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InputError(message)


def main(argv=None):
    parser = Parser(prog='dpop-proof-check', allow_abbrev=False)
    parser.add_argument('--settings', required=True)
    parser.add_argument('requests')
    try:
        args = parser.parse_args(argv)
        settings = validate_settings(parse_json(load_file(args.settings)))
        requests = validate_requests(load_file(args.requests))
        findings = check_requests(settings, requests)
    except InputError as exc:
        print('error: ' + str(exc), file=sys.stderr)
        return 2
    for request_id, check, severity, message in findings:
        print('{} {} {}: {}'.format(request_id, check, severity, message))
    return 1 if any(f[2] == 'error' for f in findings) else 0
