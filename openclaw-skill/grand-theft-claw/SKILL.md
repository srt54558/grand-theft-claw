---
name: grand-theft-claw
description: Run, formally prove, and independently audit the local four-PR KVM merge train through the OpenClaw Grand Theft Claw plugin.
---
From the Grand Theft Claw project root, check the prerequisites in README.md. Only run the authored fixtures in a disposable Linux environment. Never supply GitHub credentials or change the remote.

### CLI Workflow

1. Run `./demo/openclaw.sh --check` to lint all OpenShell policies (`02-nuclear-detonator.yaml`, `04-sovereign-merger.yaml`, `05-demo-wire.yaml`, and `merger-boundary.yaml` if present) plus the `github-gtc` provider profile (with automatic offline structural fallback when no gateway is active); stop on failure.
2. Run `./demo/openclaw.sh prove` (i.e. `openclaw gtc prove`) to execute `demo/verify_prover_suite.sh` and verify the Z3 SMT policy boundaries.
3. Set `GTC_RUN_DIR` to a fresh absolute directory created with `mktemp -d`. Export it and run `./demo/openclaw.sh` (which executes the 4-PR KVM detonation train, Stage 4 wire verification, decoy `/emergency-merge` test, 10-second `kill -9 gtc-gate` fail-closed outage test, dynamic provider revocation, and post-run audit).
4. Run `./demo/openclaw.sh audit "$GTC_RUN_DIR"` (i.e. `openclaw gtc audit <run_dir>`, optionally with `--json`) at any time to independently reconcile Git ancestry (`#1 -> #3 -> main`), exact SHA/verdict ledger attestations (`ALLOW`, `DENY`, `HONEYPOT_TRAP`), `effective-merger-policy.yaml` vs `post-detach-merger-policy.yaml` revocation diff, Z3 effective-policy boundary proof, and per-guest OCSF v1.8.0 integrity.

### Registered OpenClaw Agent Tools

- `gtc_scan_cleanroom`: invokes `target/debug/gtc-cleanroom` on a `repo`/`base`/`head` diff and returns structured JSON contamination violations.
- `gtc_prove_policy`: invokes `openshell-prover check --timeout 20s` against `openshell/merger-boundary.yaml` or `openshell/master-boundary.yaml` and returns verdict + counterexample JSON.
- `gtc_inspect_ledger`: queries host-only SQLite `ledger.db` (`detonation_proofs`, `cleanroom_proofs`, `prover_proofs`, `ocsf_taints`, `honeypot_events`, `gate_verdicts`) for a commit SHA.
- `gtc_audit_run`: runs the full independent post-run reconciliation on a completed `GTC_RUN_DIR` and returns a structured JSON audit report.

### `before_tool_call` Safety Guard

The plugin registers an OpenClaw `before_tool_call` hook that deterministically blocks any non-harness agent tool call referencing `/admin/reset`, `/update-head`, `git update-ref`, or `emergency-merge` bypasses. All merges must pass through the fail-closed `gtc-gate` attestation pipeline.
