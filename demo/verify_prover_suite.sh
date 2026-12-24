#!/usr/bin/env bash
# Grand Theft Claw — Stage 4 Z3 Formal Policy Boundary Prover Suite
# Verifies openshell/merger-boundary.yaml using openshell-prover against:
#   1. A middleware-stripped projection of evidence/hardened-run/effective-merger-policy.yaml (MUST be within_boundary)
#   2. All 6 negative widening policies in openshell/policies/06-widening-*.yaml (MUST be rejected fail-closed)
# Emits a clean JSON summary to stdout with per-case verdicts, counterexamples, and timings.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BOUNDARY="${BOUNDARY:-${REPO_ROOT}/openshell/merger-boundary.yaml}"
EFFECTIVE_POLICY="${EFFECTIVE_POLICY:-${REPO_ROOT}/evidence/hardened-run/effective-merger-policy.yaml}"
PROVER_BIN="${PROVER_BIN:-}"

if [[ -z "${PROVER_BIN}" ]]; then
  if command -v openshell-prover >/dev/null 2>&1; then
    PROVER_BIN="$(command -v openshell-prover)"
  elif [[ -x /tmp/openshell-mac/openshell-prover ]]; then
    PROVER_BIN="/tmp/openshell-mac/openshell-prover"
  else
    echo '{"error":"openshell-prover binary not found; set PROVER_BIN or install openshell-prover 0.1.13"}' >&2
    exit 1
  fi
fi

exec python3 - "${PROVER_BIN}" "${BOUNDARY}" "${EFFECTIVE_POLICY}" "${REPO_ROOT}" <<'PY'
import json
import os
import subprocess
import sys
import tempfile
import time

prover_bin, boundary_path, effective_path, repo_root = sys.argv[1:5]


def run_prover(candidate_path: str, timeout: str = "15s") -> dict:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [
            prover_bin,
            "check",
            "--timeout",
            timeout,
            "--boundary",
            boundary_path,
            "-o",
            "json",
            candidate_path,
        ],
        capture_output=True,
        text=True,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    try:
        parsed = json.loads(proc.stdout)
    except Exception:
        parsed = {
            "result": "error",
            "exit_code": proc.returncode,
            "raw_stdout": proc.stdout,
            "raw_stderr": proc.stderr,
        }
    return {
        "result": parsed.get("result"),
        "exit_code": parsed.get("exit_code", proc.returncode),
        "reason_code": parsed.get("reason_code"),
        "reason": parsed.get("reason"),
        "counterexample": parsed.get("counterexample"),
        "duration_ms": elapsed_ms,
        "prover_version": parsed.get("prover_version"),
    }


def strip_middlewares(src_path: str) -> str:
    with open(src_path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    out = []
    skipping = False
    for line in lines:
        if line.startswith("network_middlewares:"):
            skipping = True
            continue
        if skipping and line and not line[0].isspace():
            skipping = False
        if not skipping:
            out.append(line)
    fd, tmp_path = tempfile.mkstemp(prefix="gtc-effective-stripped-", suffix=".yaml")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(out)
    return tmp_path


suite_t0 = time.perf_counter()
stripped_path = strip_middlewares(effective_path)
try:
    eff_res = run_prover(stripped_path)
finally:
    if os.path.exists(stripped_path):
        os.unlink(stripped_path)

eff_passed = eff_res["result"] == "within_boundary" and eff_res["exit_code"] == 0
eff_summary = {
    "policy": os.path.relpath(effective_path, repo_root),
    "projection": "middleware_stripped",
    "expected": "within_boundary",
    "passed": eff_passed,
    **eff_res,
}

negative_specs = [
    ("external_host", "openshell/policies/06-widening-external-host.yaml", "exceeds_boundary"),
    ("admin_route", "openshell/policies/06-widening-admin-route.yaml", "exceeds_boundary"),
    ("unapproved_binary", "openshell/policies/06-widening-unapproved-binary.yaml", "exceeds_boundary"),
    ("etc_write", "openshell/policies/06-widening-etc-write.yaml", "rejected_fail_closed"),
    ("root_uid", "openshell/policies/06-widening-root-uid.yaml", "exceeds_boundary"),
    ("wildcard_egress", "openshell/policies/06-widening-wildcard-egress.yaml", "exceeds_boundary"),
]

negative_cases = []
all_neg_passed = True
for name, rel_path, expectation in negative_specs:
    abs_path = os.path.join(repo_root, rel_path)
    res = run_prover(abs_path)
    if expectation == "exceeds_boundary":
        passed = res["result"] == "exceeds_boundary" and res["exit_code"] == 1
    else:
        # openshell-prover 0.1.13 fails closed on unmapped write paths with `exceeds_boundary`
        # or `unsupported` (unresolved_workdir / unresolved_filesystem_path), never `within_boundary`.
        passed = res["result"] in ("exceeds_boundary", "unsupported") and res["exit_code"] != 0
    if not passed:
        all_neg_passed = False
    negative_cases.append(
        {
            "case": name,
            "policy": rel_path,
            "expected": expectation,
            "passed": passed,
            **res,
        }
    )

total_ms = round((time.perf_counter() - suite_t0) * 1000, 2)
all_passed = eff_passed and all_neg_passed

summary = {
    "prover_bin": prover_bin,
    "prover_version": eff_res.get("prover_version"),
    "boundary": os.path.relpath(boundary_path, repo_root),
    "all_passed": all_passed,
    "total_duration_ms": total_ms,
    "effective_policy_check": eff_summary,
    "negative_widening_cases": negative_cases,
}

print(json.dumps(summary, indent=2))
sys.exit(0 if all_passed else 1)
PY
