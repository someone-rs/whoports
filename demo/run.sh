#!/bin/sh
# Demo: start the demo servers, then ask whoports who's using the ports.
# Run from the repo root:  sh demo/run.sh
set -e
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
python3 demo/server.py &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
sleep 1
echo "--- whoports (everything listening) ---"
python3 -m whoports
echo
echo "--- whoports 8080 ---"
python3 -m whoports 8080
echo
echo "--- whoports --json 5353 ---"
python3 -m whoports --json 5353
echo
echo "--- whoports --check 8080 (exit code should be 0) ---"
python3 -m whoports --check 8080; echo "exit code: $?"
kill $SERVER_PID
trap - EXIT
