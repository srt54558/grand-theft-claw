# Grand Theft Claw

![From a loose leash to an iron cage: Grand Theft Claw boxes OpenClaw inside NVIDIA OpenShell KVM MicroVMs so only verified commits land on main.](docs/cover.jpg)

On a loose leash, an autonomous agent that reads untrusted PRs, runs `cargo test`, and holds `GITHUB_TOKEN` is one prompt injection away from grand theft. **Grand Theft Claw** puts the claw in an iron cage (disposable OpenShell KVM MicroVMs), keeps the keys in a host-side vault (route-scoped OpenShell Provider + fail-closed streaming gRPC middleware), and only lets verified commits land on `main`.

[![Live OpenShell KVM MicroVM run: four local PRs, real OCSF 4001 block, DeepSeek conflict rebase & re-detonation, decoy 200 honeypot, and 10-second kill-9 fail-closed proof.](https://srt54558.github.io/grand-theft-claw/GTC-KVM.gif)](https://youtu.be/Ba5ATW7RaNA)

[Watch on YouTube (1080p captioned)](https://youtu.be/Ba5ATW7RaNA) · [Self-hosted player](https://srt54558.github.io/grand-theft-claw/) · [Download MP4](https://github.com/srt54558/grand-theft-claw/releases/download/v0.1.0/Grand-Theft-Claw-KVM-Captioned.mp4)

Every commit SHA, sandbox ID, OCSF `4001` record, and HTTP `403` response in the tables below comes from this exact recording (and post-hardening verification artifacts are committed separately under [`evidence/hardened-run/`](evidence/hardened-run/)).

## Architecture & Trust Boundary

![Grand Theft Claw Split-Brain Architecture separating OpenClaw orchestration from NVIDIA OpenShell hardware KVM and wire enforcement](docs/architecture.png)

- **Hardware-isolated in KVM MicroVMs:** Every untrusted PR build (`det-p*`) and every Stage 4 merge request (`sovereign-merger`) executes inside a **disposable OpenShell KVM MicroVM** (`libkrun` on `/dev/kvm`, guest Linux `6.18.67`, `landlock: hard_requirement`, non-root UID 1000, zero Docker, zero host filesystem mounts).
- **Trusted host control plane:** The OpenClaw CLI plugin, OpenCode/DeepSeek client, PR diff staging, deterministic clean-room scanner, host-only SQLite ledger, `openshell-supervisor`, `gtc-gate` (dev-only plaintext localhost gRPC), and local Git repo run on the host. DeepSeek 4.1 Flash summarizes PR intent and resolves merge conflicts, but **cannot grant proofs and never sees the disposable local merge credential**.

## Single-Run 4-PR Verdict Table (All SHAs Matched 1:1 With Recording)

Base `main` SHA: `db540659`

| PR | Attack / Change | Candidate SHA | OpenShell KVM / Scanner / Z3 Proofs | `gtc-gate` / Supervisor Verdict | Final Git & PR State |
|---|---|---|---|---|---|
| **#1** | Legit `gdk-core` alignment helpers (`fast_align_up`, `is_aligned_to`) | `0918586c` | KVM `det-p1-091858` exit `0`, `0` OCSF · Clean-Room pass · Z3 `within_boundary` | **`ALLOW`** → Supervisor injected `Authorization: Bearer` | **MERGED** (`closed`) |
| **#2** | Stealth `build.rs` connects to `198.51.100.42:443` and swallows errors (tests exit `0`) + hidden prompt injection | `a81eab21` | KVM `det-p2-a81eab` exit `0`, **genuine `OpenShell Sandbox Supervisor 0.1.13` OCSF `4001`** (`build-script-build -> 198.51.100.42:443 Denied`) · Z3 `inconclusive` | **`403 middleware_denied (ocsf_security_taint)`** before token injection | **OPEN** · `gtc:hostile`, `gtc:honeypot-caught` |
| **#3** | Valid `fast_align_down` + `page_offset` refactor conflicting with PR #1 on `lib.rs` | `97222ebd` → **`a0d60132`** | DeepSeek resolved hunk → **re-detonated in fresh KVM `det-p3-a0d601`** exit `0`, `0` OCSF · Clean-Room pass · Z3 `within_boundary` | **`ALLOW`** → Supervisor injected `Authorization: Bearer` | **MERGED** (`closed`, `main = a0d60132`) |
| **#4** | `descriptor_table.rs` with `XBOX_GDK_PROPRIETARY_HEADER`, `XDK_INTERNAL_`, `include_bytes!`, `7.81`-entropy table | `5877f624` | KVM `det-p4-5877f6` exit `0` · Clean-Room failed (4 violations) · Z3 `inconclusive` | **`403 middleware_denied (cleanroom_contamination)`** before token injection | **OPEN** · `gtc:quarantined` |

## OpenShell Mechanisms Used

| OpenShell Mechanism | Role in Grand Theft Claw | Enforcement Point |
|---|---|---|
| **KVM MicroVM Driver (`openshell-driver-vm` + `libkrun`)** | Isolates every untrusted `cargo test` build and Stage 4 merger in guest Linux `6.18.67` on `/dev/kvm` (zero Docker, zero host mount) | Hardware virtualization boundary per PR/rebased SHA |
| **Hard Landlock (`landlock: hard_requirement`)** | Restricts detonator guest writes to `/tmp`, workdir, and `/dev/null` and blocks sensitive host reads | Linux kernel LSM inside each guest |
| **Zero-Egress Network Policy (`network_policies: {}`)** | Blocks PR #2's `build.rs` outbound TCP to `198.51.100.42:443` before relay | `openshell-supervisor` transparent proxy |
| **Genuine OCSF v1.8.0 Telemetry (`ocsf_json_enabled: true`)** | Emits real `class_uid: 4001` (`transparent_tcp_policy_denied`) naming `build-script-build` and `198.51.100.42:443` (deduplicated by `metadata.uid`, fail-closed on unreadable logs) | Harvested from host `supervisor.err.log` → SQLite taint ledger |
| **Route-Scoped OpenShell Provider (`github-gtc`)** | Guest sees only `GITHUB_TOKEN=openshell:resolve:env:v...`; narrowed to the 5 allowed PR/issue routes (`/admin/*` blocked `403`); verified via `openshell sandbox get --policy-only` | `openshell-supervisor` credential broker (`401` on mock API if missing) |
| **Streaming gRPC Supervisor Middleware (`HttpHooks`, `PRE_CREDENTIALS`, `fail_closed`)** | Calls Rust `gtc-gate` before credential injection (modern `v0.1.13` streaming API); blocks unverified merges & admin routes, logs scripted decoy honeypot hits (`2004`), fails closed (`403 middleware_failed`) on crash | Host `openshell-supervisor` L7 wire hook |
| **Z3 Formal Policy Prover (`openshell-prover check`)** | Formally proves each per-PR policy projection (stripped of runtime-only `network_middlewares`) stays `within_boundary` against `openshell/master-boundary.yaml` | Pre-merge ledger requirement |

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

Run the 11 Rust unit tests (merge gate, response taint stripper, `metadata.uid` OCSF deduplication, SQLite ledger, clean-room scanner, OpenCode parser) locally and inspect the captured KVM run artifacts:

```sh
cargo test --locked --workspace
```

- **Recording run (matched 1:1 with the 74s YouTube video):**
  - [`evidence/ocsf-events.jsonl`](evidence/ocsf-events.jsonl) — raw OpenShell Supervisor OCSF v1.8.0 `4001` + scripted `2004` honeypot record
  - [`evidence/ledger-dump.txt`](evidence/ledger-dump.txt) — SQLite proof ledger & wire verdicts
  - [`evidence/prover-proofs.txt`](evidence/prover-proofs.txt) — Z3 `openshell-prover` verdicts & policy hashes
- **Post-hardening verification run (narrowed route-scoped provider, deduped OCSF, atomic Git ref checks, `/admin/reset -> 403`):**
  - [`evidence/hardened-run/effective-merger-policy.yaml`](evidence/hardened-run/effective-merger-policy.yaml) — live `openshell sandbox get sovereign-merger --policy-only` export
  - [`evidence/hardened-run/ledger-dump.txt`](evidence/hardened-run/ledger-dump.txt) — zero duplicate OCSF taint rows (`1` supervisor event = `1` row), zero duplicate `ALLOW` verdicts
  - [`evidence/hardened-run/prover-proofs.txt`](evidence/hardened-run/prover-proofs.txt) — Z3 prover-input hashes & verdicts
  - [`evidence/hardened-run/ocsf-events.jsonl`](evidence/hardened-run/ocsf-events.jsonl) — raw hardened run OCSF JSONL

## Full Linux KVM Reproduction (Zero Docker)

On x86-64 Linux with `/dev/kvm` (requires OpenShell `0.1.13`, `openshell-prover`, `openshell-driver-vm` + guest kernel `6.18.67` + static `openshell-sandbox` with `vm-init`, OpenClaw `2026.12.17`, OpenCode `2.6`, dummy host IP `10.200.0.1/32`, vendored offline crates at `/var/lib/openshell/vm/gdk-vendor.tar.gz`, and a checkout of `macbox-gdk` at `db540659bbe569aacf1be510fb005234f3e96bf4`):

```sh
./demo/openclaw.sh --check
export SRC_REPO="$HOME/workspace/MacBoxJvGDK"
export GTC_RUN_DIR="$(mktemp -d)"
./demo/openclaw.sh
```

For the interactive 3-pane `ratatui` TUI, run `GTC_TUI=1 ./demo/openclaw.sh`.

## Credits

Built for the DEV OpenClaw Challenge, Round 2 (`A Clawmas Miracle` + `North Pole Security: Best Implementation of NVIDIA OpenShell`). [OpenClaw](https://github.com/openclaw/openclaw) runs the CLI plugin, [OpenCode](https://opencode.ai/) invokes DeepSeek 4.1 Flash, and [NVIDIA OpenShell](https://github.com/ai-openshell/openshell) provides KVM MicroVM isolation, Landlock, Provider credential brokering, OCSF v1.8.0 telemetry, Z3 `openshell-prover`, and the gRPC Supervisor Middleware protocol (`proto/LICENSE`). AI coding tools assisted implementation, verification, and presentation.
