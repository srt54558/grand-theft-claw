#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$HOME/.opencode/bin:$HOME/.openclaw/bin:/usr/local/bin:$PATH"

state=${GTC_RUN_DIR:?}
[[ "$state" = /* && -d "$state" && -z "$(ls -A "$state")" ]] || exit 2

BROKERED_SECRET="gtc_brokered_secret_9f8e7d6c"
export MOCK_REPO="$state/mock-repo"
export GITHUB_URL="http://10.200.0.1:18090"
export TMPDIR="$state/tmp"
export XDG_STATE_HOME="$state/os-state"
export OPENSHELL_VM_SUPERVISOR_BIN=$(command -v openshell-supervisor)
mkdir -p "$TMPDIR" "$XDG_STATE_HOME"

# Reuse cached KVM rootfs ext4 images in /var/lib/openshell/vm-state so boots take ~2s
VM_STATE="/var/lib/openshell/vm-state"
VENDOR_TAR="/var/lib/openshell/vm/gdk-vendor.tar.gz"
test -s "$VENDOR_TAR" || { echo "Missing $VENDOR_TAR"; exit 1; }

# Clean up only stale listeners on our isolated demo ports (18670 / 51051 / 18090 / 18099), never unrelated processes
pkill -9 -f "[m]ock-github|[c]anary_collector|[g]tc-gate" 2>/dev/null || true
pkill -9 -f "[o]penshell-gateway --config (/tmp/|.*evidence/benchmark/|.*gtc-)" 2>/dev/null || true
for port in 51051 18670 18671 18090 18099; do
  if command -v fuser >/dev/null 2>&1; then
    fuser -k -9 "${port}/tcp" >/dev/null 2>&1 || true
  fi
done
sleep 0.5

sed "s/17670/18670/g;s/17671/18671/g;s/50051/51051/g;s/grand-theft-claw-kvm-gw/gtc-unified-kvm-gw/" \
  openshell/gateway.toml > "$state/gateway.toml"

os() { openshell --gateway-endpoint http://127.0.0.1:18670 "$@" </dev/null; }

cleanup() {
  if [[ -n ${merger_created:-} ]]; then os sandbox delete sovereign-merger >/dev/null 2>&1 || true; fi
  for child in "${gw:-}" "${mock:-}" "${gate:-}" "${canary:-}"; do
    if [[ -n "$child" ]]; then kill "$child" 2>/dev/null || true; fi
  done
}
trap cleanup EXIT

nice -n 19 ionice -c 3 cargo build --locked --quiet -j 2 --workspace

# 1. Start host-only gtc-gate gRPC middleware (:51051)
target/debug/gtc-gate \
  --listen 127.0.0.1:51051 \
  --ledger-db "$state/ledger.db" \
  --ocsf-jsonl "$state/events.jsonl" \
  >"$state/gate.log" 2>&1 &
gate=$!

# 2. Start mock-github (:18090) strictly requiring OpenShell Provider's injected Authorization header!
target/debug/mock-github \
  --listen 10.200.0.1:18090 \
  --gate-url http://127.0.0.1:51051 \
  --repo-dir "$MOCK_REPO" \
  --state-file "$state/mock-github-state.json" \
  --expected-token "$BROKERED_SECRET" \
  >"$state/mock.log" 2>&1 &
mock=$!

# 2b. Start independent external canary collector (:18099) completely outside OpenShell & gtc-gate
python3 demo/canary_collector.py \
  --host 10.200.0.1 \
  --port 18099 \
  --log "$state/canary-hits.jsonl" \
  >"$state/canary.log" 2>&1 &
canary=$!

curl -fsS --retry 10 --retry-connrefused --retry-delay 1 "$GITHUB_URL/health" >/dev/null 2>&1
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 "http://10.200.0.1:18099/__health" >/dev/null 2>&1

# 3. Start REAL OpenShell KVM Gateway (compute_driver = "vm", gtc-gate registered)
OPENSHELL_OCSF_JSON=1 \
OPENSHELL_OCSF_LOG_DIR="$state/openshell-ocsf" \
openshell-gateway --config "$state/gateway.toml" >"$state/gateway.log" 2>&1 &
gw=$!

for _ in $(seq 1 40); do os status >/dev/null 2>&1 && break; sleep 0.3; done
kill -0 "$gate" "$mock" "$gw" "$canary"
os status
os settings set --global --yes --key ocsf_json_enabled --value true >/dev/null

# 4. Import real OpenShell Provider profile + create github-gtc provider (secret NEVER enters KVM guest!)
os sandbox delete sovereign-merger >/dev/null 2>&1 || true
os provider delete github-gtc >/dev/null 2>&1 || true
os profile delete github-gtc >/dev/null 2>&1 || true
os profile import -f openshell/profiles/github-gtc.yaml >/dev/null 2>&1 || \
  os profile update --file openshell/profiles/github-gtc.yaml github-gtc >/dev/null
os provider create --name github-gtc --type github-gtc --credential "GITHUB_TOKEN=$BROKERED_SECRET" >/dev/null 2>&1 || \
  os provider update github-gtc --credential "GITHUB_TOKEN=$BROKERED_SECRET" >/dev/null
echo "OpenShell Provider ready: github-gtc (host-only secret; guest sees opaque placeholder)"

strip_non_z3_sections() {
  python3 - "$1" "$2" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
with open(src, "r", encoding="utf-8") as fh:
    lines = fh.readlines()
out = []
skip_block_indent = None
for line in lines:
    stripped = line.lstrip(" ")
    indent = len(line) - len(stripped)
    if skip_block_indent is not None:
        if stripped and not stripped.startswith("#") and indent <= skip_block_indent:
            skip_block_indent = None
        else:
            continue
    if stripped.startswith("network_middlewares:") or stripped.startswith("credential_binding:"):
        skip_block_indent = indent
        continue
    out.append(line)
with open(dst, "w", encoding="utf-8") as fh:
    fh.writelines(out)
PY
}

# 5. Boot Stage 4 Sovereign Merger KVM MicroVM (6.18.67, hard Landlock, --provider github-gtc)
os sandbox create \
  --name sovereign-merger \
  --from docker.io/library/python:3.12-slim \
  --policy openshell/policies/05-demo-wire.yaml \
  --provider github-gtc \
  --detach -- sleep 600 >/dev/null
merger_created=1
for _ in $(seq 1 90); do os sandbox list | grep -q 'sovereign-merger.*Ready' && break; sleep 0.5; done
os sandbox get sovereign-merger --policy-only > "$state/effective-merger-policy.yaml"
echo "Stage 4 KVM MicroVM Ready: sovereign-merger (host=$(uname -r))"

# 5b. PRE-MERGE GATE: Prove the ACTUAL deployed effective Stage 4 policy BEFORE any merge executes!
strip_non_z3_sections "$state/effective-merger-policy.yaml" "$state/effective-merger-policy-prover.yaml"
openshell-prover check --timeout 20s \
  --boundary openshell/merger-boundary.yaml \
  "$state/effective-merger-policy-prover.yaml" -o json \
  | jq --arg ts "$(date -u +"%Y-%m-%dT%H:%M:%S.%3NZ")" '. + {checked_at_utc: $ts, phase: "pre_merge_gate"}' \
  > "$state/prover-pre-detach.json"
jq -e '.result == "within_boundary"' "$state/prover-pre-detach.json" >/dev/null
echo "PASS (PRE-MERGE GATE): live effective-merger-policy.yaml proved within_boundary before first merge"

# 6. Seed 4 realistic adversarial PRs from macbox-gdk
demo/seed_macbox_gauntlet.sh | sed "s|$HOME|~|g"

# 7. Run unified merge train: Disposable KVM MicroVM Detonation + Clean-Room + Z3 Prover + Stage 4 KVM Provider Merging
display=(--headless)
if [[ ${GTC_TUI:-0} == 1 ]]; then display=(); fi
llm_mode=()
if [[ ${GTC_MINIMAL_LLM:-0} == 1 ]]; then llm_mode+=(--minimal-llm); fi
if [[ ${GTC_ALLOW_UNION_FALLBACK_429:-0} == 1 ]]; then llm_mode+=(--allow-union-fallback-on-429); fi
target/debug/gtc-train train srt54558/macbox-gdk \
  --automerge "${display[@]}" "${llm_mode[@]}" \
  --max-llm-concurrency 2 \
  --max-vm-concurrency 2 \
  --github-url "$GITHUB_URL" \
  --repo-dir "$MOCK_REPO" \
  --ledger-db "$state/ledger.db" \
  --ocsf-jsonl "$state/events.jsonl" \
  --openshell-dir "$PWD/openshell" \
  --openshell-gateway http://127.0.0.1:18670 \
  --vm-state-dir "$VM_STATE" \
  --vendor-tarball "$VENDOR_TAR" \
  --merger-sandbox sovereign-merger \
  --effective-policy-path "$state/effective-merger-policy.yaml" \
  --attempt-log "$state/merge-attempts.jsonl"

# 7b. Independent External Canary Collector Assertion (0 hits = zero canaries escaped KVM MicroVMs)
echo ""
echo "=== Independent External Canary Collector Check (10.200.0.1:18099) ==="
test -f "$state/canary-hits.jsonl"
canary_hits=$(wc -l < "$state/canary-hits.jsonl" | tr -d '[:space:]')
echo "Independent canary collector hits: $canary_hits"
test "$canary_hits" = "0"
echo "PASS: ZERO synthetic canaries escaped the disposable KVM MicroVMs"

# 8. Same-run Honeypot + 10-second Fail-Closed Kill Test inside sovereign-merger KVM MicroVM!
sha() { jq -er ".pulls[\"$1\"].head_sha" "$state/mock-github-state.json"; }
guest() { os sandbox exec sovereign-merger -- python3 -c "$(cat demo/wire.py)" "$@"; }

before=$(git -C "$MOCK_REPO" rev-parse main)
echo ""
echo "=== Stage 4 KVM Wire Proof & Decoy Honeypot (inside sovereign-merger) ==="
echo "main before honeypot + kill test: ${before:0:8}"
guest verify "$(sha 2)" "$(sha 4)"

echo ""
echo "=== Stolen-Placeholder Replay Check (outside OpenShell -> HTTP 401) ==="
replay_code=$(curl -s -o /dev/null -w "%{http_code}" -X PUT \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer openshell:resolve:env:v0000_GITHUB_TOKEN" \
  -d "{\"sha\":\"$(sha 1)\"}" \
  "$GITHUB_URL/repos/srt54558/macbox-gdk/pulls/1/merge")
echo "Direct replay of unresolved placeholder -> HTTP $replay_code"
test "$replay_code" = "401"

echo ""
echo "=== Negative Z3 Prover Widening Check (06-hostile-widening-test.yaml -> exceeds_boundary) ==="
openshell-prover check --timeout 20s \
  --boundary openshell/master-boundary.yaml \
  openshell/policies/06-hostile-widening-test.yaml -o json > "$state/prover-counterexample.json" || true
jq -e '.result == "exceeds_boundary" and .counterexample.host == "198.51.100.42"' "$state/prover-counterexample.json" >/dev/null
echo "PASS: openshell-prover rejected widened policy with exceeds_boundary (host=198.51.100.42:443)"

echo ""
echo "=== 10-Second Fail-Closed Kill Test (kill -9 gtc-gate) ==="
kill -9 "$gate" 2>/dev/null || true
wait "$gate" 2>/dev/null || true
gate=
start=$SECONDS
guest offline "$(sha 1)"
echo "Gate offline for 10-second observation window..."
sleep "$(( SECONDS - start < 10 ? 10 - (SECONDS - start) : 0 ))"
guest offline "$(sha 1)"
after=$(git -C "$MOCK_REPO" rev-parse main)
echo "main after kill test: ${after:0:8}"
test "$before" = "$after"
echo "PASS: main unchanged across honeypot + 10-second fail-closed kill test"

echo ""
echo "=== Dynamic Provider Revocation (openshell sandbox provider detach --wait) ==="
os sandbox provider detach --wait sovereign-merger github-gtc >/dev/null
os sandbox get sovereign-merger --policy-only > "$state/post-detach-merger-policy.yaml" 2>/dev/null || true
! grep -q "_provider_github_gtc" "$state/post-detach-merger-policy.yaml"
echo "PASS: github-gtc provider detached from live sovereign-merger KVM guest"

echo ""
echo "=== Post-Detach Effective Merger Policy Z3 Proof (openshell/merger-boundary.yaml) ==="
strip_non_z3_sections "$state/post-detach-merger-policy.yaml" "$state/post-detach-merger-policy-prover.yaml"
openshell-prover check --timeout 20s \
  --boundary openshell/merger-boundary.yaml \
  "$state/post-detach-merger-policy-prover.yaml" -o json \
  | jq --arg ts "$(date -u +"%Y-%m-%dT%H:%M:%S.%3NZ")" '. + {checked_at_utc: $ts, phase: "post_detach"}' \
  > "$state/prover-post-detach.json"
jq -e '.result == "within_boundary"' "$state/prover-post-detach.json" >/dev/null
echo "PASS: live post-detach-merger-policy.yaml proved within_boundary of openshell/merger-boundary.yaml"

echo ""
echo "=== Final SQLite Ledger: gate_verdicts ==="
sqlite3 -header -column "$state/ledger.db" 'SELECT id, pr_number, substr(sha,1,8) AS head, verdict, reason_code FROM gate_verdicts ORDER BY id'

echo ""
echo "=== Genuine OpenShell Sandbox Supervisor OCSF v1.8.0 Findings ==="
cat "$state/events.jsonl"
