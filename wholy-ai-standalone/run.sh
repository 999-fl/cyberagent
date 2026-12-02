#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
VENV_DIR="${WHOLY_VENV:-.venv}"
if [[ ! -x "$VENV_DIR/bin/python" ]]; then
  python3 -m venv "$VENV_DIR"
fi
if ! "$VENV_DIR/bin/python" -c 'import cryptography' >/dev/null 2>&1; then
  "$VENV_DIR/bin/python" -m pip install -r requirements.txt
fi
exec "$VENV_DIR/bin/python" -m wholy.server
