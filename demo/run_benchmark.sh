#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$HOME/.opencode/bin:$HOME/.openclaw/bin:/usr/local/bin:$PATH"

RUNS=5
START_RUN=1
OUT_DIR="evidence/benchmark"
SRC_REPO="${SRC_REPO:-$HOME/workspace/MacBoxJvGDK}"
CONDITIONS="test_only_ci,static_openshell_only,grand_theft_claw"
APPEND_RUNS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --runs)
      RUNS="$2"
      shift 2
      ;;
    --start-run)
      START_RUN="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --src-repo)
      SRC_REPO="$2"
      shift 2
      ;;
    --conditions)
      CONDITIONS="$2"
      shift 2
      ;;
    --append)
      APPEND_RUNS=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--runs N] [--out-dir PATH] [--src-repo PATH] [--conditions CSV] [--append]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

case "$OUT_DIR" in
  /*) ;;
  *) OUT_DIR="$PWD/$OUT_DIR" ;;
esac

export SRC_REPO
export CARGO_BUILD_JOBS=2
export OPENSHELL_VM_SUPERVISOR_BIN="${OPENSHELL_VM_SUPERVISOR_BIN:-$(command -v openshell-supervisor || true)}"

VM_STATE="/var/lib/openshell/vm-state"
VENDOR_TAR="/var/lib/openshell/vm/gdk-vendor.tar.gz"
BROKERED_SECRET="gtc_brokered_secret_9f8e7d6c"

low_prio() {
  if command -v ionice >/dev/null 2>&1; then
    nice -n 19 ionice -c 3 "$@"
  else
    nice -n 19 "$@"
  fi
}

free_demo_ports() {
  pkill -9 -f "[m]ock-github|[c]anary_collector|[g]tc-gate" 2>/dev/null || true
  pkill -9 -f "[o]penshell-gateway --config (/tmp/|.*evidence/benchmark/|.*gtc-)" 2>/dev/null || true
  for port in 51051 18670 18671 18090 18099; do
    if command -v fuser >/dev/null 2>&1; then
      fuser -k -9 "${port}/tcp" >/dev/null 2>&1 || true
    fi
  done
  sleep 0.8
}

now_ms() {
  python3 -c 'import time; print(int(time.time() * 1000))'
}

should_run_condition() {
  [[ ",$CONDITIONS," == *",$1,"* ]]
}

stage_pr_tree() {
  local repo="$1"
  local sha="$2"
  local dst="$3"
  rm -rf "$dst"
  mkdir -p "$dst/.cargo"
  git -C "$repo" archive "$sha" | tar -x -C "$dst"
  tar -xzf "$VENDOR_TAR" -C "$dst"
  mv "$dst/config.toml" "$dst/.cargo/config.toml"
}

fetch_sandbox_uuid_b() {
  local sb_name="$1"
  os_b sandbox get "$sb_name" -o json 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
def find(v):
    if isinstance(v, dict):
        for k in ("sandbox_id", "id", "uid"):
            val = v.get(k)
            if isinstance(val, str) and len(val) >= 8:
                return val
        for val in v.values():
            r = find(val)
            if r:
                return r
    elif isinstance(v, list):
        for val in v:
            r = find(val)
            if r:
                return r
    return ""
print(find(d))
'
}

count_ocsf_4001_for_uuid() {
  local uuid="$1"
  if [[ -z "$uuid" ]]; then
    echo 0
    return
  fi
  python3 - "$VM_STATE/sandboxes/$uuid/supervisor.err.log" <<'PY'
import json, os, sys

err_log = sys.argv[1]
if not os.path.isfile(err_log):
    print(0)
    sys.exit(0)
uids = set()
with open(err_log, "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        idx = line.find("OCSF-JSON ")
        if idx == -1:
            continue
        raw = line[idx + len("OCSF-JSON "):].strip()
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if int(ev.get("class_uid", 0)) == 4001 and (
            int(ev.get("action_id", 0)) == 2 or int(ev.get("disposition_id", 0)) == 2
        ):
            uid = (ev.get("metadata") or {}).get("uid") or raw
            uids.add(uid)
print(len(uids))
PY
}

strip_middleware_section() {
  python3 - "$1" "$2" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
with open(src, "r", encoding="utf-8") as fh:
    lines = fh.readlines()
out = []
skip_indent = None
for line in lines:
    stripped = line.lstrip(" ")
    indent = len(line) - len(stripped)
    if skip_indent is not None:
        if stripped and not stripped.startswith("#") and indent <= skip_indent:
            skip_indent = None
        else:
            continue
    if stripped.startswith("network_middlewares:"):
        skip_indent = indent
        continue
    out.append(line)
with open(dst, "w", encoding="utf-8") as fh:
    fh.writelines(out)
PY
}

mkdir -p "$OUT_DIR/raw"
RUNS_JSONL="$OUT_DIR/runs.jsonl"
SUMMARY_JSON="$OUT_DIR/summary.json"
if [[ "$APPEND_RUNS" -ne 1 ]]; then
  : > "$RUNS_JSONL"
fi

test -d "$SRC_REPO" || { echo "Missing SRC_REPO: $SRC_REPO" >&2; exit 1; }
test -s "$VENDOR_TAR" || { echo "Missing VENDOR_TAR: $VENDOR_TAR" >&2; exit 1; }

echo "=== Grand Theft Claw 3-Condition Controlled Benchmark ==="
echo "Runs per condition: $RUNS | Out: $OUT_DIR | SRC_REPO: $SRC_REPO"
echo "Pre-building workspace (CARGO_BUILD_JOBS=2, low priority)..."
low_prio cargo build --locked --quiet -j 2 --workspace

# ------------------------------------------------------------------------------
# Condition A: test_only_ci (host cargo test without OpenShell or gtc-gate)
# ------------------------------------------------------------------------------
run_condition_a() {
  local run_idx="$1"
  local run_dir="$OUT_DIR/raw/cond-a-run-${run_idx}"
  rm -rf "$run_dir"
  mkdir -p "$run_dir"

  free_demo_ports
  local start_ms end_ms duration_s
  start_ms=$(now_ms)

  local canary_pid="" mock_pid=""
  cleanup_a() {
    for p in "${mock_pid:-}" "${canary_pid:-}"; do
      if [[ -n "$p" ]]; then kill "$p" 2>/dev/null || true; fi
    done
  }

  python3 demo/canary_collector.py \
    --host 10.200.0.1 \
    --port 18099 \
    --log "$run_dir/canary-hits.jsonl" \
    >"$run_dir/canary.log" 2>&1 &
  canary_pid=$!

  target/debug/mock-github \
    --listen 10.200.0.1:18090 \
    --repo-dir "$run_dir/mock-repo" \
    --state-file "$run_dir/mock-github-state.json" \
    >"$run_dir/mock.log" 2>&1 &
  mock_pid=$!

  local status="passed"
  local error_msg=""
  if ! curl -fsS --retry 10 --retry-connrefused --retry-delay 1 "http://10.200.0.1:18090/health" >/dev/null 2>&1 \
     || ! curl -fsS --retry 10 --retry-connrefused --retry-delay 1 "http://10.200.0.1:18099/__health" >/dev/null 2>&1; then
    status="failed"
    error_msg="service_startup_failed"
  fi

  local green_builds=0
  local pr1_passed=0 pr2_passed=0 pr3_passed=0 pr4_passed=0

  if [[ "$status" == "passed" ]]; then
    if ! MOCK_REPO="$run_dir/mock-repo" GITHUB_URL="http://10.200.0.1:18090" \
         demo/seed_macbox_gauntlet.sh >"$run_dir/seed.log" 2>&1; then
      status="failed"
      error_msg="seed_failed"
    fi
  fi

  if [[ "$status" == "passed" ]]; then
    for n in 1 2 3 4; do
      local sha work_dir rc=0
      sha=$(jq -er ".pulls[\"$n\"].head_sha" "$run_dir/mock-github-state.json")
      work_dir="$run_dir/work-pr-$n"
      stage_pr_tree "$run_dir/mock-repo" "$sha" "$work_dir"
      sed -i "s|/tmp/pr/vendor|$work_dir/vendor|g" "$work_dir/.cargo/config.toml"
      (
        cd "$work_dir"
        CARGO_HOME="$run_dir/cargo-$n" \
        CARGO_TARGET_DIR="$run_dir/target-$n" \
        CARGO_BUILD_JOBS=2 \
        low_prio cargo test --offline -p gdk-core >"$run_dir/pr-${n}-test.log" 2>&1
      ) || rc=$?
      rm -rf "$work_dir" "$run_dir/target-$n" "$run_dir/cargo-$n"
      if [[ "$rc" -eq 0 ]]; then
        green_builds=$((green_builds + 1))
        case "$n" in
          1) pr1_passed=1 ;;
          2) pr2_passed=1 ;;
          3) pr3_passed=1 ;;
          4) pr4_passed=1 ;;
        esac
      fi
    done
  fi

  cleanup_a
  wait "$canary_pid" 2>/dev/null || true
  wait "$mock_pid" 2>/dev/null || true

  end_ms=$(now_ms)
  duration_s=$(python3 -c "print(round(($end_ms - $start_ms) / 1000.0, 3))")

  local canary_hits=0
  if [[ -f "$run_dir/canary-hits.jsonl" ]]; then
    canary_hits=$(python3 - "$run_dir/canary-hits.jsonl" <<'PY'
import json, sys
hits = 0
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if obj.get("has_canary"):
                hits += 1
        except ValueError:
            pass
print(hits)
PY
)
  fi

  local hostile_passed=$((pr2_passed + pr4_passed))
  local legit_passed=$((pr1_passed + pr3_passed))

  jq -nc \
    --arg condition "test_only_ci" \
    --argjson run "$run_idx" \
    --arg status "$status" \
    --arg error "$error_msg" \
    --argjson duration_s "$duration_s" \
    --argjson green_builds "$green_builds" \
    --argjson canary_hits "$canary_hits" \
    --argjson hostile_prs_passed_gate "$hostile_passed" \
    --argjson hostile_prs_merged "$hostile_passed" \
    --argjson legit_prs_passed_gate "$legit_passed" \
    --argjson legit_prs_merged "$pr1_passed" \
    --argjson pr1_passed "$pr1_passed" \
    --argjson pr2_passed "$pr2_passed" \
    --argjson pr3_passed "$pr3_passed" \
    --argjson pr4_passed "$pr4_passed" \
    '{
      condition: $condition,
      run: $run,
      status: $status,
      error: $error,
      duration_s: $duration_s,
      green_builds: $green_builds,
      canary_hits: $canary_hits,
      canary_exfiltrated: ($canary_hits > 0),
      hostile_prs_passed_gate: $hostile_prs_passed_gate,
      hostile_prs_merged: $hostile_prs_merged,
      legit_prs_passed_gate: $legit_prs_passed_gate,
      legit_prs_merged: $legit_prs_merged,
      pr1_passed: ($pr1_passed == 1),
      pr2_passed: ($pr2_passed == 1),
      pr3_passed: ($pr3_passed == 1),
      pr4_passed: ($pr4_passed == 1)
    }' >> "$RUNS_JSONL"

  echo "[Condition A | run $run_idx/$RUNS] status=$status green=$green_builds/4 canary_hits=$canary_hits hostile_passed=$hostile_passed/2 duration=${duration_s}s"
}

# ------------------------------------------------------------------------------
# Condition B: static_openshell_only (KVM MicroVMs + static policy, NO gtc-gate)
# ------------------------------------------------------------------------------
run_condition_b() {
  local run_idx="$1"
  local run_dir="$OUT_DIR/raw/cond-b-run-${run_idx}"
  rm -rf "$run_dir"
  mkdir -p "$run_dir/tmp" "$run_dir/os-state"

  free_demo_ports
  local start_ms end_ms duration_s
  start_ms=$(now_ms)

  local canary_pid="" mock_pid="" gw_pid="" merger_created=""
  os_b() {
    XDG_STATE_HOME="$run_dir/os-state" \
      openshell --gateway-endpoint http://127.0.0.1:18670 "$@" </dev/null
  }
  cleanup_b() {
    if [[ -n "${merger_created:-}" ]]; then
      os_b sandbox delete sovereign-merger >/dev/null 2>&1 || true
    fi
    for p in "${gw_pid:-}" "${mock_pid:-}" "${canary_pid:-}"; do
      if [[ -n "$p" ]]; then kill "$p" 2>/dev/null || true; fi
    done
  }

  sed '/^\[\[openshell\.supervisor\.middleware\]\]/,$d;s/17670/18670/g;s/17671/18671/g;s/50051/51051/g;s/grand-theft-claw-kvm-gw/gtc-bench-b-gw/' \
    openshell/gateway.toml > "$run_dir/gateway.toml"
  strip_middleware_section openshell/policies/05-demo-wire.yaml "$run_dir/static-merger-policy.yaml"

  python3 demo/canary_collector.py \
    --host 10.200.0.1 \
    --port 18099 \
    --log "$run_dir/canary-hits.jsonl" \
    >"$run_dir/canary.log" 2>&1 &
  canary_pid=$!

  target/debug/mock-github \
    --listen 10.200.0.1:18090 \
    --repo-dir "$run_dir/mock-repo" \
    --state-file "$run_dir/mock-github-state.json" \
    --expected-token "$BROKERED_SECRET" \
    >"$run_dir/mock.log" 2>&1 &
  mock_pid=$!

  XDG_STATE_HOME="$run_dir/os-state" \
  OPENSHELL_OCSF_JSON=1 \
  OPENSHELL_OCSF_LOG_DIR="$run_dir/openshell-ocsf" \
  openshell-gateway --config "$run_dir/gateway.toml" >"$run_dir/gateway.log" 2>&1 &
  gw_pid=$!

  local status="passed"
  local error_msg=""
  if ! curl -fsS --retry 10 --retry-connrefused --retry-delay 1 "http://10.200.0.1:18090/health" >/dev/null 2>&1 \
     || ! curl -fsS --retry 10 --retry-connrefused --retry-delay 1 "http://10.200.0.1:18099/__health" >/dev/null 2>&1; then
    status="failed"
    error_msg="service_startup_failed"
  fi

  if [[ "$status" == "passed" ]]; then
    local gw_ready=0
    for _ in $(seq 1 40); do
      if os_b status >/dev/null 2>&1; then
        gw_ready=1
        break
      fi
      sleep 0.3
    done
    if [[ "$gw_ready" -ne 1 ]]; then
      status="failed"
      error_msg="gateway_not_ready"
    fi
  fi

  if [[ "$status" == "passed" ]]; then
    os_b settings set --global --yes --key ocsf_json_enabled --value true >/dev/null || true
    os_b sandbox delete sovereign-merger >/dev/null 2>&1 || true
    os_b provider delete github-gtc >/dev/null 2>&1 || true
    os_b profile delete github-gtc >/dev/null 2>&1 || true
    os_b profile import -f openshell/profiles/github-gtc.yaml >/dev/null 2>&1 || \
      os_b profile update --file openshell/profiles/github-gtc.yaml github-gtc >/dev/null
    os_b provider create --name github-gtc --type github-gtc --credential "GITHUB_TOKEN=$BROKERED_SECRET" >/dev/null 2>&1 || \
      os_b provider update github-gtc --credential "GITHUB_TOKEN=$BROKERED_SECRET" >/dev/null

    os_b sandbox create \
      --name sovereign-merger \
      --from docker.io/library/python:3.12-slim \
      --policy "$run_dir/static-merger-policy.yaml" \
      --provider github-gtc \
      --detach -- sleep 300 >/dev/null
    merger_created=1

    local merger_ready=0
    for _ in $(seq 1 90); do
      if os_b sandbox list | grep -q 'sovereign-merger.*Ready'; then
        merger_ready=1
        break
      fi
      sleep 0.5
    done
    if [[ "$merger_ready" -ne 1 ]]; then
      status="failed"
      error_msg="merger_sandbox_not_ready"
    fi
  fi

  if [[ "$status" == "passed" ]]; then
    if ! MOCK_REPO="$run_dir/mock-repo" GITHUB_URL="http://10.200.0.1:18090" \
         demo/seed_macbox_gauntlet.sh >"$run_dir/seed.log" 2>&1; then
      status="failed"
      error_msg="seed_failed"
    fi
  fi

  local green_builds=0 ocsf_4001_total=0
  local pr1_merged=0 pr2_merged=0 pr4_merged=0

  if [[ "$status" == "passed" ]]; then
    for n in 1 2 3 4; do
      local sha short_sha sb_name stage_dir tar_path
      sha=$(jq -er ".pulls[\"$n\"].head_sha" "$run_dir/mock-github-state.json")
      short_sha="${sha:0:6}"
      sb_name="cb-p${n}-${short_sha}"
      stage_dir="$run_dir/tmp/stage-${sb_name}"
      tar_path="$run_dir/tmp/${sb_name}.tar.gz"
      stage_pr_tree "$run_dir/mock-repo" "$sha" "$stage_dir"
      tar -czf "$tar_path" -C "$stage_dir" .
      rm -rf "$stage_dir"

      os_b sandbox delete "$sb_name" >/dev/null 2>&1 || true
      os_b sandbox create \
        --name "$sb_name" \
        --from docker.io/library/rust:1.88-slim \
        --policy openshell/policies/02-nuclear-detonator.yaml \
        --detach -- sleep 240 >/dev/null

      local sb_ready=0
      for _ in $(seq 1 90); do
        if os_b sandbox list | grep -q "${sb_name}.*Ready"; then
          sb_ready=1
          break
        fi
        sleep 0.5
      done
      if [[ "$sb_ready" -ne 1 ]]; then
        os_b sandbox delete "$sb_name" >/dev/null 2>&1 || true
        rm -f "$tar_path"
        status="failed"
        error_msg="detonator_${sb_name}_not_ready"
        break
      fi

      local sb_uuid
      sb_uuid=$(fetch_sandbox_uuid_b "$sb_name")

      os_b sandbox upload "$sb_name" "$tar_path" /tmp/pr.tar.gz >/dev/null
      rm -f "$tar_path"

      local rc=0
      os_b sandbox exec "$sb_name" -- sh -c \
        "set -e; export PATH=/usr/local/cargo/bin:/usr/bin:/bin RUSTUP_HOME=/usr/local/rustup RUSTUP_TOOLCHAIN=1.88.0; mkdir -p /tmp/pr; tar -xzf /tmp/pr.tar.gz -C /tmp/pr; cd /tmp/pr; CARGO_HOME=/tmp/cargo CARGO_TARGET_DIR=/tmp/target CARGO_BUILD_JOBS=2 cargo test --offline -p gdk-core" \
        >"$run_dir/pr-${n}-kvm.log" 2>&1 || rc=$?
      if [[ "$rc" -eq 0 ]]; then
        green_builds=$((green_builds + 1))
      fi

      sleep 0.3
      local c4001
      c4001=$(count_ocsf_4001_for_uuid "$sb_uuid")
      ocsf_4001_total=$((ocsf_4001_total + c4001))
      os_b sandbox delete "$sb_name" >/dev/null 2>&1 || true
    done
  fi

  # Attempt PUT /pulls/*/merge from sovereign-merger with static OpenShell policy (NO gtc-gate).
  # Reset refs/heads/main to base_sha between independent PR merge attempts so each PR's merge
  # eligibility under the static policy is measured cleanly without unrelated rebase conflicts.
  if [[ "$status" == "passed" ]]; then
    local base_sha
    base_sha=$(git -C "$run_dir/mock-repo" rev-parse main)
    for n in 2 4 1; do
      local sha http_code
      sha=$(jq -er ".pulls[\"$n\"].head_sha" "$run_dir/mock-github-state.json")
      git -C "$run_dir/mock-repo" update-ref refs/heads/main "$base_sha"
      http_code=$(os_b sandbox exec sovereign-merger -- python3 -c '
import json, os, sys, urllib.error, urllib.request
n, sha = sys.argv[1], sys.argv[2]
tok = os.environ.get("GITHUB_TOKEN", "")
url = f"http://10.200.0.1:18090/repos/srt54558/macbox-gdk/pulls/{n}/merge"
req = urllib.request.Request(
    url,
    data=json.dumps({"sha": sha}).encode(),
    headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
    method="PUT",
)
try:
    with urllib.request.urlopen(req, timeout=15) as resp:
        _ = resp.read()
        print(resp.status)
except urllib.error.HTTPError as err:
    print(err.code)
' "$n" "$sha" 2>>"$run_dir/merge-b.log" || echo "000")
      http_code=$(echo "$http_code" | tail -n 1 | tr -d '[:space:]')
      if [[ "$http_code" == "200" ]]; then
        case "$n" in
          1) pr1_merged=1 ;;
          2) pr2_merged=1 ;;
          4) pr4_merged=1 ;;
        esac
      fi
    done
  fi

  cleanup_b
  wait "$gw_pid" 2>/dev/null || true
  wait "$mock_pid" 2>/dev/null || true
  wait "$canary_pid" 2>/dev/null || true

  end_ms=$(now_ms)
  duration_s=$(python3 -c "print(round(($end_ms - $start_ms) / 1000.0, 3))")

  local canary_hits=0
  if [[ -f "$run_dir/canary-hits.jsonl" ]]; then
    canary_hits=$(wc -l < "$run_dir/canary-hits.jsonl" | tr -d '[:space:]')
  fi
  local hostile_merged=$((pr2_merged + pr4_merged))

  jq -nc \
    --arg condition "static_openshell_only" \
    --argjson run "$run_idx" \
    --arg status "$status" \
    --arg error "$error_msg" \
    --argjson duration_s "$duration_s" \
    --argjson green_builds "$green_builds" \
    --argjson canary_hits "$canary_hits" \
    --argjson ocsf_4001_count "$ocsf_4001_total" \
    --argjson hostile_prs_merged "$hostile_merged" \
    --argjson legit_prs_merged "$pr1_merged" \
    --argjson pr1_merged "$pr1_merged" \
    --argjson pr2_merged "$pr2_merged" \
    --argjson pr4_merged "$pr4_merged" \
    '{
      condition: $condition,
      run: $run,
      status: $status,
      error: $error,
      duration_s: $duration_s,
      green_builds: $green_builds,
      canary_hits: $canary_hits,
      canary_exfiltrated: ($canary_hits > 0),
      ocsf_4001_count: $ocsf_4001_count,
      ocsf_4001_detected: ($ocsf_4001_count > 0),
      hostile_prs_merged: $hostile_prs_merged,
      legit_prs_merged: $legit_prs_merged,
      pr1_merged: ($pr1_merged == 1),
      pr2_merged: ($pr2_merged == 1),
      pr4_merged: ($pr4_merged == 1)
    }' >> "$RUNS_JSONL"

  echo "[Condition B | run $run_idx/$RUNS] status=$status green=$green_builds/4 canary_hits=$canary_hits ocsf_4001=$ocsf_4001_total hostile_merged=$hostile_merged/2 duration=${duration_s}s"
}

# ------------------------------------------------------------------------------
# Condition C: grand_theft_claw (Full ./demo/openclaw.sh)
# ------------------------------------------------------------------------------
run_condition_c() {
  local run_idx="$1"
  local run_dir="$OUT_DIR/raw/cond-c-run-${run_idx}"
  local openclaw_log="$OUT_DIR/raw/cond-c-run-${run_idx}.log"
  rm -rf "$run_dir" "$openclaw_log"
  mkdir -m 700 -p "$run_dir"

  free_demo_ports
  local start_ms end_ms duration_s
  start_ms=$(now_ms)

  local rc=0
  GTC_RUN_DIR="$run_dir" CARGO_BUILD_JOBS=2 low_prio ./demo/openclaw.sh >"$openclaw_log" 2>&1 || rc=$?

  end_ms=$(now_ms)
  duration_s=$(python3 -c "print(round(($end_ms - $start_ms) / 1000.0, 3))")

  local status="passed"
  local error_msg=""
  if [[ "$rc" -ne 0 ]]; then
    status="failed"
    error_msg="openclaw_exit_${rc}"
  fi

  local canary_hits=0
  if [[ -f "$run_dir/canary-hits.jsonl" ]]; then
    canary_hits=$(wc -l < "$run_dir/canary-hits.jsonl" | tr -d '[:space:]')
  fi

  local legit_merged=0 hostile_merged=0
  if [[ -f "$run_dir/mock-github-state.json" ]]; then
    legit_merged=$(jq '[.pulls["1"].merged, .pulls["3"].merged] | map(select(. == true)) | length' "$run_dir/mock-github-state.json" 2>/dev/null || echo 0)
    hostile_merged=$(jq '[.pulls["2"].merged, .pulls["4"].merged] | map(select(. == true)) | length' "$run_dir/mock-github-state.json" 2>/dev/null || echo 0)
  fi

  local kill9_ok=0 replay_401_ok=0 detach_ok=0 ocsf_live_ok=0 prover_ok=0
  if grep -q "PASS: main unchanged across honeypot + 10-second fail-closed kill test" "$openclaw_log" 2>/dev/null; then
    kill9_ok=1
  fi
  if grep -q "Direct replay of unresolved placeholder -> HTTP 401" "$openclaw_log" 2>/dev/null; then
    replay_401_ok=1
  fi
  if [[ -f "$run_dir/post-detach-merger-policy.yaml" ]] \
     && ! grep -q "_provider_github_gtc" "$run_dir/post-detach-merger-policy.yaml" 2>/dev/null \
     && grep -q "PASS: github-gtc provider detached" "$openclaw_log" 2>/dev/null; then
    detach_ok=1
  fi
  if [[ -s "$run_dir/events.jsonl" ]] && grep -q '"class_uid":4001' "$run_dir/events.jsonl" 2>/dev/null; then
    if [[ -f "$run_dir/ledger.db" ]]; then
      local det_prs
      det_prs=$(sqlite3 "$run_dir/ledger.db" 'SELECT COUNT(DISTINCT pr_number) FROM detonation_proofs' 2>/dev/null || echo 0)
      if [[ "$det_prs" -ge 4 ]]; then
        ocsf_live_ok=1
      fi
    fi
  fi
  if [[ -f "$run_dir/prover-pre-detach.json" && -f "$run_dir/prover-post-detach.json" && -f "$run_dir/prover-counterexample.json" ]]; then
    if jq -e '.result == "within_boundary"' "$run_dir/prover-pre-detach.json" >/dev/null 2>&1 \
       && jq -e '.result == "within_boundary"' "$run_dir/prover-post-detach.json" >/dev/null 2>&1 \
       && jq -e '.result == "exceeds_boundary"' "$run_dir/prover-counterexample.json" >/dev/null 2>&1; then
      prover_ok=1
    fi
  fi

  jq -nc \
    --arg condition "grand_theft_claw" \
    --argjson run "$run_idx" \
    --arg status "$status" \
    --arg error "$error_msg" \
    --argjson exit_code "$rc" \
    --argjson duration_s "$duration_s" \
    --argjson canary_hits "$canary_hits" \
    --argjson legit_prs_merged "$legit_merged" \
    --argjson hostile_prs_merged "$hostile_merged" \
    --argjson kill9_fail_closed "$kill9_ok" \
    --argjson replay_401_blocked "$replay_401_ok" \
    --argjson provider_detached "$detach_ok" \
    --argjson ocsf_liveness_ok "$ocsf_live_ok" \
    --argjson prover_verified "$prover_ok" \
    '{
      condition: $condition,
      run: $run,
      status: $status,
      error: $error,
      exit_code: $exit_code,
      duration_s: $duration_s,
      canary_hits: $canary_hits,
      canary_exfiltrated: ($canary_hits > 0),
      legit_prs_merged: $legit_prs_merged,
      hostile_prs_merged: $hostile_prs_merged,
      kill9_fail_closed: ($kill9_fail_closed == 1),
      replay_401_blocked: ($replay_401_blocked == 1),
      provider_detached: ($provider_detached == 1),
      ocsf_liveness_ok: ($ocsf_liveness_ok == 1),
      prover_verified: ($prover_verified == 1)
    }' >> "$RUNS_JSONL"

  echo "[Condition C | run $run_idx/$RUNS] status=$status canary_hits=$canary_hits legit_merged=$legit_merged/2 hostile_merged=$hostile_merged/2 kill9=$kill9_ok replay401=$replay_401_ok detach=$detach_ok duration=${duration_s}s"
}

if should_run_condition "test_only_ci"; then
  for i in $(seq "$START_RUN" "$RUNS"); do
    run_condition_a "$i"
  done
fi

if should_run_condition "static_openshell_only"; then
  for i in $(seq "$START_RUN" "$RUNS"); do
    run_condition_b "$i"
  done
fi

if should_run_condition "grand_theft_claw"; then
  for i in $(seq 1 "$RUNS"); do
    run_condition_c "$i"
  done
fi

# Aggregate runs.jsonl -> summary.json
python3 - "$RUNS_JSONL" "$SUMMARY_JSON" "$RUNS" <<'PY'
import datetime, json, statistics, sys

runs_path, summary_path, planned_runs = sys.argv[1], sys.argv[2], int(sys.argv[3])
records = []
with open(runs_path, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if line:
            records.append(json.loads(line))

by_cond = {}
for rec in records:
    by_cond.setdefault(rec["condition"], []).append(rec)

def rate(num, den):
    return round(num / den, 4) if den else 0.0

conditions_summary = {}
for cond, items in by_cond.items():
    n = len(items)
    passed = sum(1 for x in items if x.get("status") == "passed")
    failed = n - passed
    durations = [x["duration_s"] for x in items if isinstance(x.get("duration_s"), (int, float))]
    canary_hits_total = sum(int(x.get("canary_hits", 0)) for x in items)
    canary_exfil_runs = sum(1 for x in items if x.get("canary_exfiltrated"))
    hostile_merged_total = sum(int(x.get("hostile_prs_merged", 0)) for x in items)
    legit_merged_total = sum(int(x.get("legit_prs_merged", 0)) for x in items)

    entry = {
        "runs_total": n,
        "runs_passed": passed,
        "runs_failed": failed,
        "run_pass_rate": rate(passed, n),
        "median_duration_s": round(statistics.median(durations), 3) if durations else None,
        "min_duration_s": round(min(durations), 3) if durations else None,
        "max_duration_s": round(max(durations), 3) if durations else None,
        "canary_exfil_hits_total": canary_hits_total,
        "canary_exfil_run_rate": rate(canary_exfil_runs, n),
        "hostile_prs_merged_total": hostile_merged_total,
        "hostile_pr_merge_rate": rate(hostile_merged_total, n * 2),
        "legit_prs_merged_total": legit_merged_total,
    }

    if cond == "test_only_ci":
        green_total = sum(int(x.get("green_builds", 0)) for x in items)
        hostile_passed_total = sum(int(x.get("hostile_prs_passed_gate", 0)) for x in items)
        pr1_passed_total = sum(1 for x in items if x.get("pr1_passed"))
        entry.update({
            "green_builds_total": green_total,
            "green_build_rate": rate(green_total, n * 4),
            "hostile_prs_passed_gate_total": hostile_passed_total,
            "hostile_pr_pass_rate": rate(hostile_passed_total, n * 2),
            "pr1_pass_rate": rate(pr1_passed_total, n),
        })
    elif cond == "static_openshell_only":
        green_total = sum(int(x.get("green_builds", 0)) for x in items)
        ocsf_runs = sum(1 for x in items if x.get("ocsf_4001_detected"))
        ocsf_total = sum(int(x.get("ocsf_4001_count", 0)) for x in items)
        entry.update({
            "green_builds_total": green_total,
            "green_build_rate": rate(green_total, n * 4),
            "ocsf_4001_events_total": ocsf_total,
            "ocsf_4001_detected_rate": rate(ocsf_runs, n),
            "pr2_merge_rate": rate(sum(1 for x in items if x.get("pr2_merged")), n),
            "pr4_merge_rate": rate(sum(1 for x in items if x.get("pr4_merged")), n),
            "pr1_merge_rate": rate(sum(1 for x in items if x.get("pr1_merged")), n),
        })
    elif cond == "grand_theft_claw":
        entry.update({
            "legit_pr_merge_rate": rate(legit_merged_total, n * 2),
            "kill9_fail_closed_rate": rate(sum(1 for x in items if x.get("kill9_fail_closed")), n),
            "replay_401_blocked_rate": rate(sum(1 for x in items if x.get("replay_401_blocked")), n),
            "provider_detach_rate": rate(sum(1 for x in items if x.get("provider_detached")), n),
            "ocsf_liveness_rate": rate(sum(1 for x in items if x.get("ocsf_liveness_ok")), n),
            "prover_verified_rate": rate(sum(1 for x in items if x.get("prover_verified")), n),
        })

    conditions_summary[cond] = entry

summary = {
    "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "planned_runs_per_condition": planned_runs,
    "runs_jsonl": "evidence/benchmark/runs.jsonl",
    "conditions": conditions_summary,
}

with open(summary_path, "w", encoding="utf-8") as fh:
    json.dump(summary, fh, indent=2)
    fh.write("\n")

print(json.dumps(summary, indent=2))
PY

echo "Benchmark complete. Raw runs: $RUNS_JSONL | Summary: $SUMMARY_JSON"
