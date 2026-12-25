# Helpers for servers/*/smoke.sh. POSIX sh: images run ash or dash.
# Sourced inside the image under test, from /smoke.

SERVER=""

smoke() { echo "smoke: $*"; }

fail() {
  echo "smoke: FAIL: $*" >&2
  if [ -n "$SERVER" ] && [ -f /tmp/smoke-server.log ]; then
    echo "--- server log ---" >&2
    tail -n 40 /tmp/smoke-server.log >&2
  fi
  exit 1
}

# python_is MAJOR.MINOR: the interpreter the image runs.
python_is() {
  have=$(python -c 'import sys; print("%d.%d" % sys.version_info[:2])') || fail "python does not run"
  [ "$have" = "$1" ] || fail "python $have, want $1"
  smoke "python $have"
}

# pip_absent: the build ran pip check and then removed pip. Fails if pip is back.
pip_absent() {
  ! python -c 'import pip' 2>/dev/null || fail "pip is still installed"
  smoke "pip removed"
}

# reqs_installed FILE: every `name==version` pin in FILE is installed at that version.
reqs_installed() {
  python - "$1" <<'PY' || fail "installed versions differ from $1"
import importlib.metadata as metadata
import re
import sys

bad, count = [], 0
for line in open(sys.argv[1]):
    match = re.match(r'^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==([^\s;\\#]+)', line)
    if not match:
        continue
    count += 1
    name, want = match.groups()
    try:
        have = metadata.version(name)
    except metadata.PackageNotFoundError:
        have = None
    if have != want:
        bad.append(f'{name} {have} != {want}')
if not count:
    bad.append('no pins found')
print('\n'.join(bad) if bad else f'smoke: {count} pinned packages installed at their pins')
sys.exit(1 if bad else 0)
PY
}

# no_rust_sources: no Cargo.lock, Cargo.toml or .rs file under site-packages. Wheels with a Rust
# core (temporalio) ship their crate sources, and Trivy reads a stray Cargo.lock as installed
# crates, though the compiled extension holds none of them.
no_rust_sources() {
  left=$(python - <<'PY'
import os
import sysconfig

root = sysconfig.get_paths()['purelib']
for top, _, files in os.walk(root):
    for name in files:
        if name in ('Cargo.lock', 'Cargo.toml') or name.endswith('.rs'):
            print(os.path.join(top, name))
PY
  ) || fail "site-packages walk failed"
  [ -z "$left" ] || fail "Rust sources left in site-packages: $(echo "$left" | head -n 5)"
  smoke "no Rust crate sources or lockfiles in site-packages"
}

# serve CMD...: start the entrypoint in the background, logging to /tmp.
serve() {
  "$@" >/tmp/smoke-server.log 2>&1 &
  SERVER=$!
  smoke "started: $*"
}

stop_server() {
  [ -z "$SERVER" ] || kill "$SERVER" 2>/dev/null || true
  SERVER=""
}

# http_ok URL [SECONDS] [EXPECT]: wait for a 200 whose body contains EXPECT.
http_ok() {
  python - "$1" "${2:-60}" "${3:-}" <<'PY' || fail "$1 did not answer"
import sys, time, urllib.request

url, wait, expect = sys.argv[1], float(sys.argv[2]), sys.argv[3]
deadline, last = time.monotonic() + wait, ''
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            body = response.read().decode('utf-8', 'replace')
            if response.status == 200 and expect in body:
                print(f'smoke: {url} -> 200 {body[:120]}')
                sys.exit(0)
            last = f'{response.status} {body[:200]}'
    except Exception as error:  # not up yet
        last = repr(error)
    time.sleep(1)
print(f'last answer: {last}', file=sys.stderr)
sys.exit(1)
PY
}

# mcp_tools PORT TOOL...: the server answers initialize and lists exactly these tools.
mcp_tools() {
  port=$1
  shift
  python /smoke/mcp_probe.py "http://127.0.0.1:$port/mcp" "$@" || fail "MCP tools/list on :$port"
}

# fake_kubeconfig: point the Kubernetes client at an address that answers nothing.
# Outside a Pod the clients fall back to $KUBECONFIG; this keeps them offline.
fake_kubeconfig() {
  cat >/tmp/smoke-kubeconfig <<'KC'
apiVersion: v1
kind: Config
clusters: [{name: smoke, cluster: {server: "https://127.0.0.1:9"}}]
users: [{name: smoke, user: {token: smoke-placeholder}}]
contexts: [{name: smoke, context: {cluster: smoke, user: smoke}}]
current-context: smoke
KC
  echo /tmp/smoke-kubeconfig
}

# fake_json PORT JSON: answer every request on 127.0.0.1:PORT with JSON, for an
# entrypoint that must talk to its upstream once on its first call (the Vault server logs in).
fake_json() {
  python - "$1" "$2" >/tmp/smoke-fake.log 2>&1 <<'PY' &
import http.server, sys

port, body = int(sys.argv[1]), sys.argv[2].encode()


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self):
        length = int(self.headers.get('Content-Length') or 0)
        if length:
            self.rfile.read(length)
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = reply

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(('127.0.0.1', port), Handler).serve_forever()
PY
  FAKE=$!
  http_ok "http://127.0.0.1:$1/" 10 >/dev/null
  smoke "fake upstream on :$1"
}
