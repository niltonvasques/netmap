#!/usr/bin/env bash
# Start netmap on http://127.0.0.1:8765  (pass --host 0.0.0.0 to expose on LAN)
cd "$(dirname "$0")" && exec uv run netmap "$@"
