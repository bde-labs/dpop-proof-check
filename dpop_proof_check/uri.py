from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

_UNRESERVED = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~'


def _percent(value):
    def replace(match):
        byte = int(match.group(1), 16)
        ch = chr(byte)
        return ch if ch in _UNRESERVED else '%' + match.group(1).upper()
    if re.search(r'%(?![0-9A-Fa-f]{2})', value):
        raise ValueError('invalid percent encoding')
    return re.sub(r'%([0-9A-Fa-f]{2})', replace, value)


def remove_dot_segments(path):
    output = ''
    while path:
        if path.startswith('../'):
            path = path[3:]
        elif path.startswith('./'):
            path = path[2:]
        elif path.startswith('/./'):
            path = path[2:]
        elif path == '/.':
            path = '/'
        elif path.startswith('/../'):
            path = path[3:]
            output = output.rsplit('/', 1)[0]
        elif path == '/..':
            path = '/'
            output = output.rsplit('/', 1)[0]
        elif path in ('.', '..'):
            path = ''
        else:
            index = path.find('/', 1 if path.startswith('/') else 0)
            if index < 0:
                output += path
                path = ''
            else:
                output += path[:index]
                path = path[index:]
    return output


def normalize_htu(uri: str, *, allow_query_or_fragment: bool = False) -> str:
    if not isinstance(uri, str) or not uri or any(ord(c) <= 32 or ord(c) >= 127 for c in uri):
        raise ValueError('invalid URI characters')
    if not allow_query_or_fragment and ('?' in uri or '#' in uri):
        raise ValueError('query or fragment in htu')
    try:
        parts = urlsplit(uri)
        scheme = parts.scheme.lower()
        netloc = parts.netloc
        if scheme not in ('http', 'https') or not netloc or '@' in netloc:
            raise ValueError('invalid URI authority')
        if netloc.startswith('['):
            end = netloc.find(']')
            if end < 0 or '[' in netloc[1:] or ']' in netloc[end+1:]:
                raise ValueError('invalid IPv6 literal')
            if '%' in netloc[1:end]:
                raise ValueError('scoped IPv6 literal')
            ipaddress.IPv6Address(netloc[1:end])
            host = '[' + netloc[1:end].lower() + ']'
            rest = netloc[end+1:]
            if rest and not rest.startswith(':'):
                raise ValueError('invalid authority')
            port = rest[1:] if rest else ''
        else:
            if '[' in netloc or ']' in netloc or netloc.count(':') > 1:
                raise ValueError('invalid host')
            host, sep, port = netloc.partition(':')
            if not host or not re.fullmatch(r"(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-Fa-f]{2})+", host):
                raise ValueError('invalid host')
            host = re.sub(r'%[0-9A-F]{2}|.', lambda m: m.group(0) if m.group(0).startswith('%') else m.group(0).lower(), _percent(host))
        if port:
            if not re.fullmatch(r'[0-9]+', port) or not 1 <= int(port) <= 65535:
                raise ValueError('invalid port')
            number = int(port)
            port = '' if (scheme, number) in (('http', 80), ('https', 443)) else ':' + str(number)
        if not re.fullmatch(r"(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-Fa-f]{2})*", parts.path):
            raise ValueError('invalid path')
        for component in (parts.query, parts.fragment):
            if not re.fullmatch(r"(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*", component):
                raise ValueError('invalid query or fragment')
        path = remove_dot_segments(_percent(parts.path)) or '/'
        return scheme + '://' + host + port + path
    except (ValueError, UnicodeError) as exc:
        raise ValueError('invalid URI') from exc
