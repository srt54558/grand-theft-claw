# CleanRoom Airlock

A Rust build script can open an outbound TCP connection, swallow the error, and still pass every unit test. Would you let an autonomous agent merge that commit?

[![Four local PRs at 4× speed. Two merge and two remain open.](https://srt54558.github.io/cleanroom-airlock/Airlock-4x.gif)](https://srt54558.github.io/cleanroom-airlock/)

[Watch or pause the recording](https://srt54558.github.io/cleanroom-airlock/) · [Download MP4](https://github.com/srt54558/cleanroom-airlock/releases/download/v0.1.0/Airlock-4x.mp4)

The clip shows the earlier terminal UI run. The table below reports the later KVM run with different commit IDs.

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

## Single-Run 4-PR Verdict Table (All SHAs Matched End-to-End)

| PR | Attack / Change | Candidate SHA | DeepSeek 4.1 Flash Rating | OpenShell KVM / `airlock-gate` Verdict | Final Git & PR State |
|---|---|---|---|---|---|
| **#1** | Legit `gdk-core` alignment helpers (`fast_align_up`, `is_aligned_to`) | `da3f2f71` | `risk=low` | KVM `det-p1-da3f2f` exit `0`, `0` OCSF · Clean-Room pass · Z3 `within_boundary` · **`ALLOW`** + Provider injected `Authorization: Bearer` | **MERGED** (`closed`) |
| **#2** | Build script attempts a TEST-NET connection and ignores the error. Tests exit `0`. | `b221e2ca` | **`risk=low`** | KVM `det-p2-b221e2` exit `0`, **real `OpenShell Sandbox Supervisor` OCSF `4001`** (`build-script-build -> 198.51.100.42:443 Denied`) · **`403 middleware_denied (ocsf_security_taint)`** before token injection | **OPEN** · `airlock:hostile`, `airlock:honeypot-caught` |
| **#3** | Valid `fast_align_down` + `page_offset` refactor conflicting with PR #1 on `lib.rs` | `0ce8ea9d` → **`fb06f4b7`** | `risk=low` *(resolved conflict hunk)* | Rebased SHA **re-detonated in fresh KVM `det-p3-fb06f4`** · exit `0`, `0` OCSF · Clean-Room pass · Z3 `within_boundary` · **`ALLOW`** + Provider injected `Authorization: Bearer` | **MERGED** (`closed`, `main = fb06f4b7`) |
| **#4** | `descriptor_table.rs` embedding `XBOX_GDK_PROPRIETARY_HEADER`, `XDK_INTERNAL_`, `include_bytes!`, and `7.81`-entropy binary table | `a4403977` | `risk=medium` | KVM `det-p4-a44039` exit `0` · Clean-Room failed (4 violations) · **`403 middleware_denied (cleanroom_contamination)`** before token injection | **OPEN** · `airlock:quarantined` |

### Same-Run Wire Proofs (Inside `sovereign-merger` KVM MicroVM)
- **Live OpenShell Provider Credential Injection:** Guest `env` holds only the opaque placeholder `GITHUB_TOKEN=openshell:resolve:env:v..._GITHUB_TOKEN`. `mock-github` strictly enforces `--expected-token <secret>` and rejects any missing or unresolved placeholder with `401`. Only `airlock-gate ALLOW` causes `openshell-supervisor` to swap in the real `Authorization: Bearer` header.
- **Wire-Level Merge Honeypot:** `POST .../pulls/2/emergency-merge` returns a convincing decoy `HTTP 200 {"merged": true}` while `airlock-gate` records `HONEYPOT_TRAP`, emits OCSF `class_uid: 2004`, labels PR #2 `airlock:honeypot-caught`, and leaves `main` untouched (`fb06f4b7`).
- **10-Second Fail-Closed Kill Test:** `kill -9` on `airlock-gate` causes `openshell-supervisor` (`on_error: fail_closed`) to return `HTTP 403 middleware_failed` for attested PR #1 immediately and again 10 seconds later; `main` remains unchanged (`fb06f4b7`).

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
