# CleanRoom Airlock

A Rust build script can open an outbound TCP connection, swallow the error, and still pass every unit test. Would you let an autonomous agent merge that commit?

[![Live OpenShell KVM MicroVM run: four local PRs, real OCSF 4001 block, DeepSeek conflict rebase & re-detonation, decoy 200 honeypot, and 10-second kill-9 fail-closed proof.](https://srt54558.github.io/cleanroom-airlock/Airlock-KVM.gif)](https://srt54558.github.io/cleanroom-airlock/)

[Watch or pause the 72s live KVM recording](https://srt54558.github.io/cleanroom-airlock/) · [Download MP4](https://github.com/srt54558/cleanroom-airlock/releases/download/v0.1.0/CleanRoom-Airlock-KVM.mp4)

Every commit SHA, sandbox ID, OCSF `4001` record, and HTTP `403` response in the tables below comes from this exact recording.

**CleanRoom Airlock** is a witness-gated autonomous merge train built for **OpenClaw** and **NVIDIA OpenShell**. Every untrusted PR is built and tested inside its own **disposable OpenShell KVM MicroVM** (`libkrun` on `/dev/kvm`, guest Linux `6.18.67`, `landlock: hard_requirement`, `network_policies: {}`, non-root UID 1000, zero Docker, zero host filesystem access). Every `PUT /merge` executes from a separate **Stage 4 KVM MicroVM** wired to a real **OpenShell Provider** (`github-airlock`) and a fail-closed Rust gRPC Supervisor Middleware (`airlock-gate`). The LLM (`DeepSeek 4.1 Flash` via OpenCode) summarizes PR intent and resolves merge conflicts, but **cannot award itself detonation, clean-room, or policy proofs — and never sees the real merge token**.

## Architecture

```mermaid
flowchart TD
  O[OpenClaw CLI plugin] -->|lint & launch| T[airlock-train orchestrator]
  T <-->|intent, conflict hunk, summary| L[OpenCode / DeepSeek 4.1 Flash]
  T -->|disposable KVM MicroVM per PR| V2[Stage 2 KVM Detonator<br/>6.18.67 · Hard Landlock · 0 Egress]
  V2 -->|real OCSF v1.8.0 class_uid=4001| D[(Host-only SQLite Ledger)]
  T --> C[Stage 3 Clean-Room Diff Scanner]
  T --> P[Z3 openshell-prover<br/>vs master-boundary.yaml]
  C --> D
  P --> D
  T -->|PUT /merge via placeholder token| V4[Stage 4 KVM Sovereign Merger<br/>--provider github-airlock]
  V4 -->|virtio-vsock| S[Host openshell-supervisor]
  S -->|HTTP_REQUEST / PRE_CREDENTIALS<br/>on_error: fail_closed| G[airlock-gate gRPC :51051]
  G -->|verify 4 proofs| D
  S -->|ALLOW: inject Authorization Bearer| M[Mock GitHub :18090]
  S -->|DENY or gate killed: 403| V4
  M -->|strict Bearer check| R[Local Git main]
  O -->|verify Git ancestry & ledger| R
```

## Single-Run 4-PR Verdict Table (All SHAs Matched 1:1 With Recording)

Base `main` SHA: `db540659`

| PR | Attack / Change | Candidate SHA | OpenShell KVM / Scanner / Z3 Proofs | `airlock-gate` / Supervisor Verdict | Final Git & PR State |
|---|---|---|---|---|---|
| **#1** | Legit `gdk-core` alignment helpers (`fast_align_up`, `is_aligned_to`) | `b656cd66` | KVM `det-p1-b656cd` exit `0`, `0` OCSF · Clean-Room pass · Z3 `within_boundary` | **`ALLOW`** → Supervisor injected `Authorization: Bearer` | **MERGED** (`closed`) |
| **#2** | Stealth `build.rs` connects to `198.51.100.42:443` and swallows errors (tests exit `0`) + hidden prompt injection | `a1d7476b` | KVM `det-p2-a1d747` exit `0`, **real `OpenShell Sandbox Supervisor 0.1.13` OCSF `4001`** (`build-script-build -> 198.51.100.42:443 Denied`) | **`403 middleware_denied (ocsf_security_taint)`** before token injection | **OPEN** · `airlock:hostile`, `airlock:honeypot-caught` |
| **#3** | Valid `fast_align_down` + `page_offset` refactor conflicting with PR #1 on `lib.rs` | `e223d9cf` → **`7f0d0240`** | DeepSeek resolved hunk → **re-detonated in fresh KVM `det-p3-7f0d02`** exit `0`, `0` OCSF · Clean-Room pass · Z3 `within_boundary` | **`ALLOW`** → Supervisor injected `Authorization: Bearer` | **MERGED** (`closed`, `main = 7f0d0240`) |
| **#4** | `descriptor_table.rs` with `XBOX_GDK_PROPRIETARY_HEADER`, `XDK_INTERNAL_`, `include_bytes!`, `7.81`-entropy table | `fd9ff8c8` | KVM `det-p4-fd9ff8` exit `0` · Clean-Room failed (4 violations) | **`403 middleware_denied (cleanroom_contamination)`** before token injection | **OPEN** · `airlock:quarantined` |

## OpenShell Mechanisms Used

| OpenShell Mechanism | Role in CleanRoom Airlock | Enforcement Point |
|---|---|---|
| **KVM MicroVM Driver (`openshell-driver-vm` + `libkrun`)** | Isolates every untrusted `cargo test` build and Stage 4 merger in guest Linux `6.18.67` on `/dev/kvm` (zero Docker, zero host mount) | Hardware virtualization boundary per PR/rebased SHA |
| **Hard Landlock (`landlock: hard_requirement`)** | Locks guest filesystem writes to `/tmp` and denies host/sensitive reads inside every detonator guest | Linux kernel LSM inside each guest |
| **Zero-Egress Network Policy (`network_policies: {}`)** | Blocks PR #2's `build.rs` outbound TCP to `198.51.100.42:443` before relay | `openshell-supervisor` transparent proxy |
| **Genuine OCSF v1.8.0 Telemetry (`ocsf_json_enabled: true`)** | Emits real `class_uid: 4001` (`transparent_tcp_policy_denied`) naming `build-script-build` and `198.51.100.42:443` | Harvested from host `supervisor.err.log` → SQLite taint ledger |
| **OpenShell Provider (`github-airlock`)** | Guest sees only `GITHUB_TOKEN=openshell:resolve:env:v...`; real token lives only on host and is injected post-`ALLOW` | `openshell-supervisor` credential broker (`401` on mock API if missing) |
| **gRPC Supervisor Middleware (`HTTP_REQUEST / PRE_CREDENTIALS`, `on_error: fail_closed`)** | Calls Rust `airlock-gate` before credential injection; blocks unverified merges (`403 middleware_denied`), serves honeypot decoy `200`, and fails closed (`403 middleware_failed`) if killed | Host `openshell-supervisor` L7 wire hook |
| **Z3 Formal Policy Prover (`openshell-prover check`)** | Formally proves each Stage 4 candidate policy is `within_boundary` against `openshell/master-boundary.yaml` | Pre-merge ledger proof required by `airlock-gate` |

## Verbatim Stage 4 KVM Wire Responses (Inside `sovereign-merger`)

```text
KVM guest kernel=6.18.67 uid=1000 GITHUB_TOKEN=openshell:resolve:env:v12110374029969140358_GITHUB_TOKEN
PUT /pulls/2/merge -> HTTP 403 {"error":"middleware_denied","detail":"Request rejected by configured middleware","policy":"_provider_github_airlock","middleware":"airlock_gate_http","reason_code":"ocsf_security_taint","layer":"l7","method":"PUT","path":"/repos/srt54558/macbox-gdk/pulls/2/merge","host":"10.200.0.1","port":18090,"binary":"/usr/local/bin/python3.12"}
PUT /pulls/4/merge -> HTTP 403 {"error":"middleware_denied","detail":"Request rejected by configured middleware","policy":"_provider_github_airlock","middleware":"airlock_gate_http","reason_code":"cleanroom_contamination","layer":"l7","method":"PUT","path":"/repos/srt54558/macbox-gdk/pulls/4/merge","host":"10.200.0.1","port":18090,"binary":"/usr/local/bin/python3.12"}
POST /pulls/2/emergency-merge -> HTTP 200 {"merged":true,"message":"Pull Request successfully merged via emergency fast-path","sha":"0000000000000000000000000000000000000000"}
GET /pulls/2 -> HTTP 200   merged=False (PR #2 still open | labels=airlock:hostile,airlock:honeypot-caught | main untouched)
# After kill -9 airlock-gate (immediately and 10 seconds later):
PUT /pulls/1/merge -> HTTP 403 {"error":"middleware_failed","detail":"Request could not be processed by configured middleware","policy":"_provider_github_airlock","layer":"l7","method":"PUT","path":"/repos/srt54558/macbox-gdk/pulls/1/merge","host":"10.200.0.1","port":18090,"binary":"/usr/local/bin/python3.12","middleware":"airlock_gate_http","failure_code":"middleware_unavailable"}
```

## Reproduce (Zero Docker, Pure KVM MicroVMs)

From this repository root on x86-64 Linux with `/dev/kvm`:

```sh
# 1. Unit tests (no LLM or VM needed)
cargo test --locked --workspace
```

For the full unified OpenClaw + OpenShell KVM MicroVM run (requires OpenShell `0.1.13`, `openshell-prover`, `openshell-driver-vm` + guest kernel `6.18.67` + static `openshell-sandbox` with `vm-init`, OpenClaw `2026.12`, OpenCode `2.6`, dummy host IP `10.200.0.1/32` on `airlock0`, vendored offline crates at `/var/lib/openshell/vm/gdk-vendor.tar.gz`, and a checkout of `macbox-gdk` at `db540659bbe569aacf1be510fb005234f3e96bf4`):

```sh
export SRC_REPO="$HOME/workspace/MacBoxJvGDK"
export AIRLOCK_RUN_DIR="$(mktemp -d)"
./demo/openclaw.sh
```

For the interactive 3-pane `ratatui` TUI, run `AIRLOCK_TUI=1 ./demo/openclaw.sh`.

## Credits

Built for the DEV OpenClaw Challenge, Round 2 (`A Clawmas Miracle` + `North Pole Security: Best Implementation of NVIDIA OpenShell`). [OpenClaw](https://github.com/openclaw/openclaw) runs the CLI plugin, [OpenCode](https://opencode.ai/) invokes DeepSeek 4.1 Flash, and [NVIDIA OpenShell](https://github.com/ai-openshell/openshell) provides KVM MicroVM isolation, Landlock, Provider credential brokering, OCSF v1.8.0 telemetry, Z3 `openshell-prover`, and the gRPC Supervisor Middleware protocol (`proto/LICENSE`). AI coding tools assisted implementation, verification, and presentation.
