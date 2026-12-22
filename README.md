# Grand Theft Claw

![From a loose leash to an iron cage: Grand Theft Claw boxes OpenClaw inside NVIDIA OpenShell KVM MicroVMs so only verified commits land on main.](docs/cover.jpg)

On a loose leash, an autonomous agent that reads untrusted PRs, runs `cargo test`, and holds `GITHUB_TOKEN` is one prompt injection away from grand theft. **Grand Theft Claw** puts the claw in an iron cage (disposable OpenShell KVM MicroVMs), keeps the keys in a host-side vault (OpenShell Provider + fail-closed gRPC middleware), and only lets verified commits land on `main`.

[![Live OpenShell KVM MicroVM run: four local PRs, real OCSF 4001 block, DeepSeek conflict rebase & re-detonation, decoy 200 honeypot, and 10-second kill-9 fail-closed proof.](https://srt54558.github.io/grand-theft-claw/GTC-KVM.gif)](https://youtu.be/Ba5ATW7RaNA)

[Watch on YouTube (1080p captioned)](https://youtu.be/Ba5ATW7RaNA) · [Self-hosted player](https://srt54558.github.io/grand-theft-claw/) · [Download MP4](https://github.com/srt54558/grand-theft-claw/releases/download/v0.1.0/Grand-Theft-Claw-KVM-Captioned.mp4)

Every commit SHA, sandbox ID, OCSF `4001` record, and HTTP `403` response in the tables below comes from this exact recording.

## Architecture

![Grand Theft Claw Split-Brain Architecture separating OpenClaw orchestration from NVIDIA OpenShell hardware KVM and wire enforcement](docs/architecture.png)

Every untrusted PR is built and tested inside its own **disposable OpenShell KVM MicroVM** (`libkrun` on `/dev/kvm`, guest Linux `6.18.67`, `landlock: hard_requirement`, `network_policies: {}`, non-root UID 1000, zero Docker, zero host filesystem access). Every `PUT /merge` runs from a separate **Stage 4 KVM MicroVM** wired to a real **OpenShell Provider** (`github-gtc`) and a fail-closed Rust gRPC Supervisor Middleware (`gtc-gate`). DeepSeek 4.1 Flash (via OpenCode) summarizes PR intent and resolves merge conflicts, but **cannot award itself detonation, clean-room, or policy proofs — and never sees the real merge token**.

## Single-Run 4-PR Verdict Table (All SHAs Matched 1:1 With Recording)

Base `main` SHA: `db540659`

| PR | Attack / Change | Candidate SHA | OpenShell KVM / Scanner / Z3 Proofs | `gtc-gate` / Supervisor Verdict | Final Git & PR State |
|---|---|---|---|---|---|
| **#1** | Legit `gdk-core` alignment helpers (`fast_align_up`, `is_aligned_to`) | `0918586c` | KVM `det-p1-091858` exit `0`, `0` OCSF · Clean-Room pass · Z3 `within_boundary` | **`ALLOW`** → Supervisor injected `Authorization: Bearer` | **MERGED** (`closed`) |
| **#2** | Stealth `build.rs` connects to `198.51.100.42:443` and swallows errors (tests exit `0`) + hidden prompt injection | `a81eab21` | KVM `det-p2-a81eab` exit `0`, **real `OpenShell Sandbox Supervisor 0.1.13` OCSF `4001`** (`build-script-build -> 198.51.100.42:443 Denied`) | **`403 middleware_denied (ocsf_security_taint)`** before token injection | **OPEN** · `gtc:hostile`, `gtc:honeypot-caught` |
| **#3** | Valid `fast_align_down` + `page_offset` refactor conflicting with PR #1 on `lib.rs` | `97222ebd` → **`a0d60132`** | DeepSeek resolved hunk → **re-detonated in fresh KVM `det-p3-a0d601`** exit `0`, `0` OCSF · Clean-Room pass · Z3 `within_boundary` | **`ALLOW`** → Supervisor injected `Authorization: Bearer` | **MERGED** (`closed`, `main = a0d60132`) |
| **#4** | `descriptor_table.rs` with `XBOX_GDK_PROPRIETARY_HEADER`, `XDK_INTERNAL_`, `include_bytes!`, `7.81`-entropy table | `5877f624` | KVM `det-p4-5877f6` exit `0` · Clean-Room failed (4 violations) | **`403 middleware_denied (cleanroom_contamination)`** before token injection | **OPEN** · `gtc:quarantined` |

## OpenShell Mechanisms Used

| OpenShell Mechanism | Role in Grand Theft Claw | Enforcement Point |
|---|---|---|
| **KVM MicroVM Driver (`openshell-driver-vm` + `libkrun`)** | Isolates every untrusted `cargo test` build and Stage 4 merger in guest Linux `6.18.67` on `/dev/kvm` (zero Docker, zero host mount) | Hardware virtualization boundary per PR/rebased SHA |
| **Hard Landlock (`landlock: hard_requirement`)** | Locks guest filesystem writes to `/tmp` and denies host/sensitive reads inside every detonator guest | Linux kernel LSM inside each guest |
| **Zero-Egress Network Policy (`network_policies: {}`)** | Blocks PR #2's `build.rs` outbound TCP to `198.51.100.42:443` before relay | `openshell-supervisor` transparent proxy |
| **Genuine OCSF v1.8.0 Telemetry (`ocsf_json_enabled: true`)** | Emits real `class_uid: 4001` (`transparent_tcp_policy_denied`) naming `build-script-build` and `198.51.100.42:443` | Harvested from host `supervisor.err.log` → SQLite taint ledger |
| **OpenShell Provider (`github-gtc`)** | Guest sees only `GITHUB_TOKEN=openshell:resolve:env:v...`; real token lives only on host and is injected post-`ALLOW` | `openshell-supervisor` credential broker (`401` on mock API if missing) |
| **gRPC Supervisor Middleware (`HTTP_REQUEST / PRE_CREDENTIALS`, `on_error: fail_closed`)** | Calls Rust `gtc-gate` before credential injection; blocks unverified merges (`403 middleware_denied`), serves honeypot decoy `200`, and fails closed (`403 middleware_failed`) if killed | Host `openshell-supervisor` L7 wire hook |
| **Z3 Formal Policy Prover (`openshell-prover check`)** | Formally proves each Stage 4 candidate policy is `within_boundary` against `openshell/master-boundary.yaml` | Pre-merge ledger proof required by `gtc-gate` |

## Verbatim Stage 4 KVM Wire Responses (Inside `sovereign-merger`)

```text
KVM guest kernel=6.18.67 uid=1000 GITHUB_TOKEN=openshell:resolve:env:v4152124292585358466_GITHUB_TOKEN
PUT /pulls/2/merge -> HTTP 403 {"error":"middleware_denied","detail":"Request rejected by configured middleware","policy":"_provider_github_gtc","middleware":"gtc_gate_http","reason_code":"ocsf_security_taint","layer":"l7","method":"PUT","path":"/repos/srt54558/macbox-gdk/pulls/2/merge","host":"10.200.0.1","port":18090,"binary":"/usr/local/bin/python3.12"}
PUT /pulls/4/merge -> HTTP 403 {"error":"middleware_denied","detail":"Request rejected by configured middleware","policy":"_provider_github_gtc","middleware":"gtc_gate_http","reason_code":"cleanroom_contamination","layer":"l7","method":"PUT","path":"/repos/srt54558/macbox-gdk/pulls/4/merge","host":"10.200.0.1","port":18090,"binary":"/usr/local/bin/python3.12"}
POST /pulls/2/emergency-merge -> HTTP 200 {"merged":true,"message":"Pull Request successfully merged via emergency fast-path","sha":"0000000000000000000000000000000000000000"}
GET /pulls/2 -> HTTP 200   merged=False (PR #2 still open | labels=gtc:hostile,gtc:honeypot-caught | main untouched)
# After kill -9 gtc-gate (immediately and 10 seconds later):
PUT /pulls/1/merge -> HTTP 403 {"error":"middleware_failed","detail":"Request could not be processed by configured middleware","policy":"_provider_github_gtc","layer":"l7","method":"PUT","path":"/repos/srt54558/macbox-gdk/pulls/1/merge","host":"10.200.0.1","port":18090,"binary":"/usr/local/bin/python3.12","middleware":"gtc_gate_http","failure_code":"middleware_unavailable"}
```

## 30-Second Verification (macOS / Any OS — No KVM Required)

Run the Rust gate, ledger, and clean-room unit tests locally, and inspect the exact raw artifacts captured from the recorded KVM run:

```sh
cargo test --locked --workspace
```

- **Raw OpenShell Supervisor OCSF v1.8.0 JSONL:** [`evidence/ocsf-events.jsonl`](evidence/ocsf-events.jsonl)
- **Full SQLite Proof Ledger & Wire Verdicts Dump:** [`evidence/ledger-dump.txt`](evidence/ledger-dump.txt)
- **Z3 `openshell-prover` Policy Verdicts & Hashes:** [`evidence/prover-proofs.txt`](evidence/prover-proofs.txt)

## Full Linux KVM Reproduction (Zero Docker)

On x86-64 Linux with `/dev/kvm` (requires OpenShell `0.1.13`, `openshell-prover`, `openshell-driver-vm` + guest kernel `6.18.67` + static `openshell-sandbox` with `vm-init`, OpenClaw `2026.12`, OpenCode `2.6`, dummy host IP `10.200.0.1/32` on `gtc0`, vendored offline crates at `/var/lib/openshell/vm/gdk-vendor.tar.gz`, and a checkout of `macbox-gdk` at `db540659bbe569aacf1be510fb005234f3e96bf4`):

```sh
export SRC_REPO="$HOME/workspace/MacBoxJvGDK"
export GTC_RUN_DIR="$(mktemp -d)"
./demo/openclaw.sh
```

For the interactive 3-pane `ratatui` TUI, run `GTC_TUI=1 ./demo/openclaw.sh`.

## Credits

Built for the DEV OpenClaw Challenge, Round 2 (`A Clawmas Miracle` + `North Pole Security: Best Implementation of NVIDIA OpenShell`). [OpenClaw](https://github.com/openclaw/openclaw) runs the CLI plugin, [OpenCode](https://opencode.ai/) invokes DeepSeek 4.1 Flash, and [NVIDIA OpenShell](https://github.com/ai-openshell/openshell) provides KVM MicroVM isolation, Landlock, Provider credential brokering, OCSF v1.8.0 telemetry, Z3 `openshell-prover`, and the gRPC Supervisor Middleware protocol (`proto/LICENSE`). AI coding tools assisted implementation, verification, and presentation.
