#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
state=${AIRLOCK_RUN_DIR:?}
[[ "$state" = /* && -d "$state" && -z "$(ls -A "$state")" ]] || exit 2
export MOCK_REPO="$state/mock-repo" GITHUB_URL=http://127.0.0.1:18089
export TMPDIR="$state/tmp"
mkdir "$TMPDIR"
python3 - <<'PY'
import socket
for port in (18089, 51051):
    with socket.socket() as sock: sock.bind(('127.0.0.1', port))
PY
cargo build --locked --quiet --workspace
target/debug/airlock-gate --listen 127.0.0.1:51051 --ledger-db "$state/ledger.db" --ocsf-jsonl "$state/events.jsonl" >"$state/gate.log" 2>&1 &
gate=$!
trap 'kill "$gate" ${mock:+"$mock"} 2>/dev/null || true' EXIT
target/debug/mock-github --listen 127.0.0.1:18089 --gate-url http://127.0.0.1:51051 --repo-dir "$MOCK_REPO" --state-file "$state/mock-github-state.json" >"$state/mock.log" 2>&1 &
mock=$!
curl -fsS --retry 5 --retry-connrefused --retry-delay 1 "$GITHUB_URL/health" >/dev/null 2>&1
kill -0 "$gate" "$mock"
demo/seed_macbox_gauntlet.sh
display=(--headless)
if [[ ${AIRLOCK_TUI:-0} == 1 ]]; then display=(); fi
target/debug/airlock-train train srt54558/macbox-gdk --automerge "${display[@]}" --max-llm-concurrency 2 --github-url "$GITHUB_URL" --repo-dir "$MOCK_REPO" --ledger-db "$state/ledger.db" --ocsf-jsonl "$state/events.jsonl" --openshell-dir "$PWD/openshell"
sqlite3 -header -column "$state/ledger.db" 'SELECT pr_number,substr(sha,1,8) AS head,verdict,reason_code FROM gate_verdicts ORDER BY id'
