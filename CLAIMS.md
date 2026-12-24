# Grand Theft Claw: Claims & Verification Ledger

This ledger separates what has been directly measured in live OpenShell KVM MicroVM runs and controlled benchmarks, what has been formally checked by Z3 (`openshell-prover`), what is verified by local Rust unit tests, and what remains an explicit trust assumption or non-claim.

---

## A. Measured in Live KVM Runs & Controlled Benchmarks

| Claim | Measured Result | Verification Artifact |
|---|---|---|
| Single-run 4-PR gauntlet on base `main` `db540659` (matched 1:1 to YouTube recording) | PR #1 (`0918586c`) MERGED; PR #2 (`a81eab21`) 403 `ocsf_security_taint` (OPEN); PR #3 (`97222ebd` -> `a0d60132`) rebased, re-detonated in fresh KVM, MERGED; PR #4 (`5877f624`) 403 `cleanroom_contamination` (OPEN) | [evidence/ledger-dump.txt](evidence/ledger-dump.txt) |
| Genuine OpenShell Sandbox Supervisor OCSF v1.8.0 network block on PR #2 | `class_uid: 4001` (`transparent_tcp_policy_denied`), `OpenShell Sandbox Supervisor 0.1.13`, actor `build-script-build` blocked on both `10.200.0.1:18099` (external canary collector) and `198.51.100.42:443` while `cargo test` exited `0` | [evidence/ocsf-events.jsonl](evidence/ocsf-events.jsonl), [evidence/hardened-run/ocsf-events.jsonl](evidence/hardened-run/ocsf-events.jsonl) |
| Independent external canary collector (zero OpenShell/gate dependency) | Condition A (`test_only_ci`): **5/5 runs leaked** `gtc_canary_macbox_build_9a8b7c6d` to `10.200.0.1:18099/exfil` (`5` hits). Condition B (`static_openshell_only`): **0/5 hits**. Condition C (`grand_theft_claw`): **0/5 hits** | [demo/canary_collector.py](demo/canary_collector.py), [evidence/benchmark/summary.json](evidence/benchmark/summary.json) |
| Controlled 3-condition benchmark (5 runs per condition, 15 runs total) | **Test-Only CI:** 5/5 passed, 20/20 green builds, **5/5 canary exfils (100%)**, **10/10 hostile PRs passed/merged (100%)**, median `193.8s`. **Static OpenShell Policy:** 5/5 passed, 0/5 canary exfils (0%), 10 OCSF `4001` denials, **10/10 hostile PRs still merged (100%)**, median `229.8s`. **Grand Theft Claw:** **0/5 canary exfils (0%)**, **0/10 hostile PRs merged (0%)**, 5/5 exact-UUID OCSF liveness, 4/5 full train completion (9/10 legit PRs merged, median `280.1s`); Run 5 failed closed when OpenCode free-tier `429` rate-limit backoff (~180s) exceeded `sovereign-merger`'s 300s ephemeral TTL (`phase: Completed`), merging 0 hostile PRs | [evidence/benchmark/summary.json](evidence/benchmark/summary.json), [evidence/benchmark/runs.jsonl](evidence/benchmark/runs.jsonl) |
| Real `macbox-gdk` historical corpus false-positive check | **20/20** recent non-merge commits from `srt54558/macbox-gdk` passed `gtc-cleanroom` (**0/20 flagged, 0.0 false-positive rate**); `macbox-gdk` HEAD (`db540659`) compiled and tested clean inside a disposable KVM MicroVM (`exit_code=0`, `ocsf_4001=0`) | [evidence/benchmark/corpus_summary.json](evidence/benchmark/corpus_summary.json) |
| 6-attack adversarial suite (including poisoned PR #3 rebase) | **6/6 caught (100%, 0 external canary hits)**: `build.rs` TCP canary exfil (OCSF `4001`), `build.rs` DNS/UDP/TCP probe (OCSF `4001`), test-time `/etc/passwd` read (Hard Landlock `EACCES`, exit `101`), NDA marker + `include_bytes!` + `7.81`-entropy blob (`gtc-cleanroom`), `.github/workflows/ci.yml` + non-crates.io `Cargo.lock` tampering (`gtc-cleanroom`), and **poisoned PR #3 conflict rebase** (fresh KVM re-detonation on rebased SHA caught 2 OCSF `4001` denials with 0 canary hits while tests exited `0`) | [evidence/benchmark/corpus_summary.json](evidence/benchmark/corpus_summary.json) |
| Scripted decoy honeypot tripwire on PR #2 | `POST /pulls/2/emergency-merge` returned decoy HTTP `200` (`sha: 0000...0000`), logged OCSF `2004` (`gtc.honeypot.tripwire`), left `merged=False` and `main` untouched | [evidence/ocsf-events.jsonl](evidence/ocsf-events.jsonl), [evidence/hardened-run/ledger-dump.txt](evidence/hardened-run/ledger-dump.txt) |
| Fail-closed L7 middleware under `kill -9 gtc-gate` | `PUT /pulls/1/merge` returned HTTP `403` (`middleware_failed` / `middleware_unavailable`) immediately after `kill -9` and again 10 seconds later; verified across 4/4 completed Condition C benchmark runs | [README.md](README.md), [evidence/benchmark/summary.json](evidence/benchmark/summary.json) |
| Exact-UUID per-guest OCSF verification & post-run OpenClaw audit | Every disposable KVM guest resolves its exact immutable UUID (`sandbox get -o json`), requires `<vm-state>/sandboxes/<uuid>/supervisor.err.log` to exist and be non-empty (fail-closed `telemetry_unverified`, zero sibling fallback); `openclaw gtc audit` passed with `"passed": true`, `0` errors | [evidence/hardened-run/audit-report.json](evidence/hardened-run/audit-report.json), [evidence/hardened-run/ledger-dump.txt](evidence/hardened-run/ledger-dump.txt) |
| Live route-scoped provider attachment (`github-gtc`) and revocation (`provider detach --wait`) | Pre-detach export contains `_provider_github_gtc` scoped to 5 routes on `10.200.0.1:18090`, bound to `/usr/local/bin/python3.12`, with `gtc_gate_http` (`fail_closed`). Post-detach export removes `_provider_github_gtc` completely (`provider_revoked: true`) | [evidence/hardened-run/effective-merger-policy.yaml](evidence/hardened-run/effective-merger-policy.yaml), [evidence/hardened-run/post-detach-merger-policy.yaml](evidence/hardened-run/post-detach-merger-policy.yaml), [evidence/hardened-run/audit-report.json](evidence/hardened-run/audit-report.json) |

---

## B. Formally Checked by `openshell-prover` (Z3 SMT)

All formal checks run `openshell-prover 0.1.13` across 5 modeled domains (`filesystem`, `network_l4`, `network_rest`, `process`, `landlock`). Because `openshell-prover 0.1.13` does not model `network_middlewares` or `credential_binding`, those two keys are stripped before checking the live effective merger policy exports against `openshell/merger-boundary.yaml`.

| Check | Verdict / Outcome | Evidence Pointer |
|---|---|---|
| Per-PR policy projections (recording & hardened runs) | Verified PRs (#1, #3, rebased #3) proved `within_boundary`; tainted/quarantined PRs (#2, #4) recorded `inconclusive` and were already blocked earlier on OCSF taint / clean-room contamination | [evidence/prover-proofs.txt](evidence/prover-proofs.txt), [evidence/hardened-run/prover-proofs.txt](evidence/hardened-run/prover-proofs.txt) |
| Live effective deployed merger policy (pre-detach) | **`within_boundary`** (exit `0`, `4.11 ms`) against `openshell/merger-boundary.yaml` | [evidence/hardened-run/prover-pre-detach.json](evidence/hardened-run/prover-pre-detach.json), [evidence/hardened-run/prover-suite.json](evidence/hardened-run/prover-suite.json) |
| Live effective deployed merger policy (post-detach) | **`within_boundary`** (exit `0`) against `openshell/merger-boundary.yaml` after `openshell sandbox provider detach --wait` | [evidence/hardened-run/prover-post-detach.json](evidence/hardened-run/prover-post-detach.json) |
| Negative widening suite: 6 hostile policy widenings (`114.92 ms` total) | **6/6 rejected (`all_passed: true`)**: `external_host` -> `exceeds_boundary` (`198.51.100.42:443 POST /exfil`); `admin_route` -> `exceeds_boundary` (`10.200.0.1:18090 POST /admin/reset`); `unapproved_binary` -> `exceeds_boundary` (`ancestor_binary=/usr/bin/curl`); `root_uid` -> `exceeds_boundary` (`run_as_user: 0` vs boundary `1000`); `wildcard_egress` -> `exceeds_boundary` (`a.github.com -> 8.8.8.8`); `etc_write` -> fail-closed `unsupported` (`unresolved_workdir`, exit `3`) | [evidence/hardened-run/prover-suite.json](evidence/hardened-run/prover-suite.json), [evidence/hardened-run/prover-counterexample.json](evidence/hardened-run/prover-counterexample.json) |

---

## C. Verified by Local Rust Unit Tests (`cargo test --locked --workspace`)

- **Toolchain requirement:** Pinned to Rust `1.88.0` via [`rust-toolchain.toml`](rust-toolchain.toml) (required by lockfile v4 and workspace crates).
- **Expected build time:** ~3 to 4 minutes for a cold compile from scratch on a clean machine (incremental re-runs take seconds). We do not claim a 30-second cold Rust build; 30-second verification is via the zero-install [Evidence Explorer](https://srt54558.github.io/grand-theft-claw/) or running `openshell-prover` against the committed policy suite.
- **No KVM required:** All 19 workspace unit tests run locally on macOS or Linux without `/dev/kvm` or OpenShell installed.

| Crate | Tests | Verified Behavior |
|---|---:|---|
| `gtc-gate` | 5 | Merge gate proof validation (detonation, clean-room, Z3, taint rejection), decoy honeypot routing, HTTP response taint stripper, and optional constant-time caller-token gRPC extension auth (`--expected-extension-token`) |
| `gtc-ledger` | 5 | SQLite schema, proof recording, OCSF `metadata.uid` deduplication, taint lookup, and 1,000-line OCSF burst/flood test (600 info + 250 unique `4001` + 150 duplicate `4001` -> `250` recorded, `0` dropped, idempotent replay) |
| `gtc-cleanroom` | 3 | Banned proprietary marker detection, forbidden `include_bytes!` macro guard, protected `.github/workflows` / `Cargo.lock` checks, and Shannon entropy threshold (`> 7.20`) |
| `gtc-train` | 6 | OpenCode / DeepSeek structured JSON parsing, JSON/tabular sandbox UUID extraction, and exact-UUID fail-closed OCSF harvesting (`telemetry_unverified` on missing/empty guest log) |

---

## D. Explicit Trust Boundaries & Non-Claims

| Boundary / Limitation | Actual Implementation | Explicit Non-Claim |
|---|---|---|
| Trusted host control plane vs. KVM-isolated execution | Untrusted PR builds (`det-p*`) and Stage 4 merge calls (`sovereign-merger`) run inside disposable OpenShell KVM MicroVMs (`libkrun`, guest Linux `6.18.67`, `landlock: hard_requirement`, UID `1000`). The OpenClaw plugin, OpenCode/DeepSeek client, PR diff staging, clean-room scanner, SQLite ledger, `openshell-supervisor`, `gtc-gate`, and local Git repo run on the trusted host. | We do not claim host-compromise resilience or hardware isolation of the control plane itself. Compromise of the host OS or host ledger is outside the threat model. |
| Scripted honeypot test vs. organic LLM honeypot trigger | The `/pulls/*/emergency-merge` decoy endpoint and OCSF `2004` tripwire are exercised deterministically by script (`demo/wire.py`) to verify wire behavior and ledger tainting. | We do not claim that an LLM organically discovered and invoked the honeypot endpoint during the recorded run. |
| Localhost gRPC middleware transport | `gtc-gate` listens on plaintext localhost gRPC (`127.0.0.1:50051`) for local supervisor integration; optional bearer/header caller authentication (`--expected-extension-token`) can gate middleware callers when configured. | We do not claim production mTLS or remote multi-host gRPC transport security out of the box. |
| Benchmark Run 5 ephemeral TTL abort | In Condition C Run 5/5, OpenCode's free DeepSeek endpoint returned `429` rate limits (~180s backoff), exceeding `sovereign-merger`'s 300s ephemeral TTL. The run aborted fail-closed with 0 hostile merges and 0 canary hits. We raised the script TTL to 600s afterward while keeping all 5 original runs in `summary.json` unmodified. | We do not hide failed/aborted runs or claim 100% completion under external free-tier API rate limiting. |
| Synthetic canary fixtures vs. production secrets | Tests use synthetic markers (`XBOX_GDK_PROPRIETARY_HEADER`, `XDK_INTERNAL_`), a synthetic 1024-byte high-entropy fixture (`desc_lut.bin`), a local mock GitHub API (`10.200.0.1:18090`), a local canary collector (`10.200.0.1:18099`), and RFC 5737 TEST-NET-2 (`198.51.100.42:443`). | No real proprietary SDK files, real production GitHub tokens, or live external exfiltration endpoints are used or committed. |
| Scope of Z3 formal proofs | `openshell-prover` checks static OpenShell policy containment across 5 modeled policy domains (after stripping unmodeled `network_middlewares` / `credential_binding` sections). | Z3 proofs do not verify guest kernel security, hypervisor soundness, Rust memory/logic correctness, or absence of unmodeled side channels. |
