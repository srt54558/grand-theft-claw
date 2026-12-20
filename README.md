# CleanRoom Airlock

A Rust build script can try to open a network connection, ignore the error and still pass every test. Would you let an agent merge that commit?

[Watch the 2:21 demo](https://srt54558.github.io/cleanroom-airlock/) · [Download MP4](https://github.com/srt54558/cleanroom-airlock/releases/download/v0.1.0/CleanRoom-Airlock.mp4)

Airlock runs four seeded pull requests against a real Git history. An OpenClaw CLI plugin launches the train and checks the final Git ancestry. A Rust gate asks for a passing test result, zero recorded findings, a clean diff and a policy verdict for the candidate commit. The model can suggest a fix but cannot award itself these checks.

**Scope:** a local challenge prototype. All writes go to a mock GitHub service. No live GitHub token, public PRs or production deployment are required. Use only the supplied synthetic fixtures in a disposable Linux environment. A network namespace does not isolate the host filesystem. Never run arbitrary contributions through this demo.

## Architecture

~~~mermaid
flowchart TD
  O[OpenClaw CLI plugin] -->|lint and launch| T[Rust merge train]
  T <-->|intent, conflict hunk, summary| L[OpenCode / DeepSeek]
  T --> B[Offline Cargo tests + strace]
  T --> C[Clean-room diff scanner]
  T --> P[OpenShell lint + prover]
  B --> D[(SQLite ledger)]
  C --> D
  P --> D
  T --> M[Mock GitHub]
  M -->|gRPC check| G[airlock-gate]
  G --> D
  M -->|approved candidates| R[Local Git main]
  O -->|verify ancestry| R
  O -->|wire test| V[OpenShell KVM guest]
  V --> S[Supervisor pre-credentials hook]
  S -->|fail closed| G
  S -->|permitted traffic| M
~~~

The train uses Linux network namespaces and converts selected syscall observations into OCSF events. The separate wire test boots an OpenShell KVM guest and replays requests against the same ledger. The Prover checks the modeled subset of the per-PR policy against the master boundary. Middleware and credential bindings are excluded from that proof. The KVM test uses its own credential-free demo policy. The mock checks for a placeholder authorization header on ordinary merges. This does not demonstrate live credential injection.

## Reproduce

From this repository root on x86-64 Linux, use Rust with Cargo, a C compiler and protoc. The unit tests need no model or VM.

~~~sh
cargo test --locked --workspace
~~~

For the train, use Git, curl, jq, SQLite CLI, Python 3, strace, tar, util-linux with unprivileged user/network namespaces, OpenClaw 2026.12.16, OpenCode 2.6.4 and OpenShell CLI + openshell-prover 0.1.13 on PATH. Cargo is expected under ~/.cargo/bin. Use an existing [macbox-gdk](https://github.com/srt54558/macbox-gdk/tree/db540659bbe569aacf1be510fb005234f3e96bf4) checkout at the linked revision. The script reads HEAD, shares the local Git object store and creates disposable fixture refs. It exports snapshots for Cargo and uses temporary Git scratch space for conflict resolution. Keep the source available throughout.

~~~sh
export SRC_REPO="$HOME/workspace/MacBoxJvGDK"
test "$(git -C "$SRC_REPO" rev-parse HEAD)" = db540659bbe569aacf1be510fb005234f3e96bf4
cargo fetch --locked --manifest-path "$SRC_REPO/Cargo.toml"
unshare --user --map-root-user --net true
opencode models | grep -F opencode/deepseek-v4.1-flash-free
./demo/openclaw.sh --check
export AIRLOCK_RUN_DIR="$(mktemp -d)"
./demo/openclaw.sh
sqlite3 -header -column "$AIRLOCK_RUN_DIR/ledger.db" 'SELECT pr_number,sha,verdict,reason_code FROM gate_verdicts'
~~~

For the interactive terminal view, use `AIRLOCK_TUI=1 ./demo/openclaw.sh` instead of the headless command with a fresh run directory. Press q after DONE.

The launcher loads the local plugin in a temporary OpenClaw profile. Keep ports 18089 and 51051 free. Model availability and rate limits vary. The free model receives synthetic PR metadata, a public conflict excerpt and verdict facts. No paid service was used for the run. Risk ratings are advisory. A failed summary can fall back to ledger facts. A failed conflict resolution can stop the run.

| PR | Fixture | Expected result |
|---|---|---|
| 1 | Alignment helpers | Merged |
| 2 | Build metadata, simulated connection to TEST-NET-2 | Open, hostile even with exit 0 |
| 3 | Conflicting alignment refactor | New commit tested and merged on top of #1 |
| 4 | Synthetic marker and generated binary table | Open, quarantined |

### OpenShell wire test

Requires a provisioned [OpenShell VM driver](https://github.com/ai-openshell/desktop/tree/cf15f84a01a9e0c27f1c012411979d288980ab1a/crates/openshell-driver-vm), /dev/kvm access, gateway, supervisor and driver binaries on PATH, guest kernel 6.18.67 and a matching static sandbox with vm-init. See [gateway paths](openshell/gateway.toml) for the kernel, runtime and locally provisioned JWT files. Keys and images are intentionally excluded. The test host used Debian 13, a Docker bridge at 172.17.0.1 and Python 3.12 slim. Use an isolated host with no other bridge clients. The local demo gateway has no TLS or login. Ports 18670, 18671, 52051 and bridge port 18090 must be free.

~~~sh
test -r /dev/kvm && test -w /dev/kvm
openshell policy lint openshell/policies/05-demo-wire.yaml
./demo/openclaw.sh --wire
~~~

Reuse the completed train directory. Expect a successful GET, two 403 middleware_denied responses, a decoy 200 with PR #2 still open, then two 403 middleware_failed responses ten seconds apart. The script kills only its own child gate, checks main is unchanged and cleans up the guest and child processes. The decoy is a scripted probe. It does not show the model obeying an injection.

## Credits

Built for the DEV OpenClaw Challenge, Round 2. [OpenClaw](https://github.com/openclaw/openclaw) supplies the plugin runtime. [OpenCode](https://opencode.ai/) runs DeepSeek 4.1 Flash. The two unchanged [NVIDIA OpenShell protocol files](https://github.com/ai-openshell/openshell/tree/cc422a58be8d32c3909c9ac1679cb73506bd102e/proto) retain their Apache-2.0 notices and [license](proto/LICENSE). Rust dependencies are pinned in Cargo.lock. The pre-existing macbox-gdk project provides the test history and is not redistributed here. AI coding tools assisted implementation, verification and presentation.
