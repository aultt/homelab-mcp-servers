#!/usr/bin/env bash
# Run every unit test: tests/run.sh [SERVER...]
# Needs Python 3.12 with the packages of the servers' requirements.lock files installed.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
python="${PYTHON:-python3}"
export PYTHONDONTWRITEBYTECODE=1
status=0
if [ $# -eq 0 ]; then
  echo "== repository"
  (cd "$root" && "$python" -m unittest discover -s tests) || status=1
  set -- $(cd "$root/servers" && printf '%s\n' */ | tr -d /)
fi
for name in "$@"; do
  if [ ! -d "$root/servers/$name/tests" ]; then
    echo "== $name: no unit tests, covered by the repository checks and its smoke test"
    continue
  fi
  echo "== $name"
  (cd "$root/servers/$name" && "$python" -m unittest discover -s tests) || status=1
done
exit $status
