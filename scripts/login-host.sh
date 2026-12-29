#!/usr/bin/env bash
# Run from a trusted Linux or macOS desktop session.
set -euo pipefail
cd -P "$(dirname "$0")/.."
umask 077
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-login.txt
.venv/bin/python -m playwright install chromium
exec .venv/bin/python -m image_canon login --auth-file "$PWD/config/auth.json" "$@"
