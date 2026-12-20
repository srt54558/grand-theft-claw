#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
r=${AIRLOCK_RUN_DIR:?Run demo/openclaw.sh first}
test -s "$r/ledger.db" && test -s "$r/mock-github-state.json" || exit 1
export XDG_STATE_HOME="$r/wire" OPENSHELL_VM_SUPERVISOR_BIN=$(command -v openshell-supervisor)
mkdir -p "$XDG_STATE_HOME"
sed "s/17670/18670/g;s/17671/18671/g;s/50051/52051/g;s|/var/lib/openshell/vm-state|$XDG_STATE_HOME/vm|;s/cleanroom-airlock-kvm-gw/airlock-evidence-gw/" openshell/gateway.toml > "$r/wire.toml"
os() { openshell --gateway-endpoint http://127.0.0.1:18670 "$@" </dev/null; }
cleanup() {
  if [[ -n ${created:-} ]]; then os sandbox delete wire-proof || true; fi
  for child in "${gw:-}" "${mock:-}" "${gate:-}"; do
    if [[ -n "$child" ]]; then kill "$child" 2>/dev/null || true; fi
  done
}
trap cleanup EXIT
target/debug/airlock-gate --listen 127.0.0.1:52051 --ledger-db "$r/ledger.db" --ocsf-jsonl "$r/events.jsonl" >"$r/wire-gate.log" 2>&1 &
gate=$!
target/debug/mock-github --listen 172.17.0.1:18090 --gate-url http://127.0.0.1:52051 --repo-dir "$r/mock-repo" --state-file "$r/mock-github-state.json" >"$r/wire-mock.log" 2>&1 &
mock=$!
sleep 1
kill -0 "$gate" "$mock"
openshell-gateway --config "$r/wire.toml" >"$r/gateway.log" 2>&1 &
gw=$!
for i in {1..30}; do os status >/dev/null 2>&1 && break; sleep .3; done
kill -0 "$gw"
os status
echo "Host kernel $(uname -r)"
os sandbox create --name wire-proof --from docker.io/library/python:3.12-slim --policy openshell/policies/05-demo-wire.yaml --detach -- sleep 180
created=1
for i in {1..90}; do os sandbox list | grep -q 'wire-proof.*Ready' && break; sleep 1; done
os sandbox list
sha() { jq -er ".pulls[\"$1\"].head_sha" "$r/mock-github-state.json"; }
guest() { os sandbox exec wire-proof -- python3 -c "$(cat demo/wire.py)" "$@"; }
before=$(git -C "$r/mock-repo" rev-parse main)
echo "main before: ${before:0:8}"
guest online "$(sha 2)" "$(sha 4)"
echo 'pkill -9 -P "$$" -x airlock-gate'
pkill -9 -P "$$" -x airlock-gate
wait "$gate" 2>/dev/null || true
gate=
start=$SECONDS
guest offline "$(sha 1)"
echo "Gate offline for a ten-second observation window"
sleep "$(( SECONDS - start < 10 ? 10 - (SECONDS - start) : 0 ))"
guest offline "$(sha 1)"
after=$(git -C "$r/mock-repo" rev-parse main)
echo "main after:  ${after:0:8}"
test "$before" = "$after"
echo 'PASS: main unchanged'
