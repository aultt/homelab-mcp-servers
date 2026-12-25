#!/usr/bin/env python3
"""Offline MCP smoke probe: initialize, then tools/list.

Usage: mcp_probe.py URL TOOL [TOOL...]

Talks to a local streamable-HTTP MCP server with the standard library only,
since it runs inside the image under test. It accepts both JSON and SSE replies,
and works with or without a session id. Exit 0 only when the server lists
exactly the named tools.
"""

import json
import sys
import time
import urllib.error
import urllib.request

PROTOCOL = '2025-06-18'
HEADERS = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'}


def post(url, body, session=None, timeout=10):
    headers = dict(HEADERS)
    if session:
        headers['mcp-session-id'] = session
    request = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method='POST')
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read().decode('utf-8', 'replace')
        session = response.headers.get('mcp-session-id') or session
        kind = response.headers.get('content-type', '')
    if not raw.strip() or 'id' not in body:
        return None, session
    if 'text/event-stream' in kind:
        messages = [json.loads(line[5:].strip()) for line in raw.splitlines()
                    if line.startswith('data:') and line[5:].strip()]
    else:
        loaded = json.loads(raw)
        messages = loaded if isinstance(loaded, list) else [loaded]
    for message in messages:
        if message.get('id') == body['id']:
            if 'error' in message:
                raise RuntimeError(f"{body['method']}: {message['error']}")
            return message.get('result'), session
    raise RuntimeError(f"{body['method']}: no reply with id {body['id']}")


def initialize(url, wait):
    body = {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
            'params': {'protocolVersion': PROTOCOL, 'capabilities': {},
                       'clientInfo': {'name': 'image-smoke', 'version': '1'}}}
    deadline, last = time.monotonic() + wait, None
    while time.monotonic() < deadline:
        try:
            return post(url, body)
        except (urllib.error.URLError, ConnectionError, OSError) as error:  # not listening yet
            last = error
            time.sleep(1)
    raise RuntimeError(f'no MCP server at {url} within {wait:.0f}s: {last!r}')


def tool_names(url, wait=60):
    result, session = initialize(url, wait)
    server = (result or {}).get('serverInfo', {})
    post(url, {'jsonrpc': '2.0', 'method': 'notifications/initialized'}, session)
    listed, _ = post(url, {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}}, session)
    return server, sorted(tool['name'] for tool in (listed or {}).get('tools', []))


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    url, expected = argv[1], sorted(argv[2:])
    try:
        server, names = tool_names(url)
    except (RuntimeError, ValueError, urllib.error.URLError, OSError) as error:
        print(f'smoke: MCP probe failed: {error}', file=sys.stderr)
        return 1
    missing, extra = sorted(set(expected) - set(names)), sorted(set(names) - set(expected))
    if missing or extra:
        print(f'smoke: tools differ: missing {missing}, unexpected {extra}', file=sys.stderr)
        return 1
    print(f"smoke: MCP {server.get('name', '?')} {server.get('version', '')} lists {len(names)} tools")
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
