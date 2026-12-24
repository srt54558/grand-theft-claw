#!/usr/bin/env bash
# Grand Theft Claw: Linux /dev/kvm Host Setup & Prerequisite Verification Script
# Installs pinned OpenShell 0.1.13, openshell-prover 0.1.13, Rust 1.88.0, and local
# dummy bridge IP 10.200.0.1/24, optionally builds /var/lib/openshell/vm/gdk-vendor.tar.gz,
# and STRICTLY verifies every KVM prerequisite before reporting readiness.
set -euo pipefail
export PATH="/usr/sbin:/sbin:$HOME/.openclaw/bin:$HOME/.opencode/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"

OPENSHELL_VERSION="${OPENSHELL_VERSION:-0.1.13}"
RUST_TOOLCHAIN_VERSION="${RUST_TOOLCHAIN_VERSION:-1.88.0}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
OPENSHELL_RELEASE_BASE="${OPENSHELL_RELEASE_BASE:-https://github.com/NVIDIA/OpenShell/releases/download/v${OPENSHELL_VERSION}}"
VENDOR_TAR="${VENDOR_TAR:-/var/lib/openshell/vm/gdk-vendor.tar.gz}"
BUILD_VENDOR_FROM=""
CHECK_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build-vendor-tarball)
      BUILD_VENDOR_FROM="$2"
      shift 2
      ;;
    --check-only)
      CHECK_ONLY=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--build-vendor-tarball <SRC_REPO>] [--check-only]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

log() { printf '[setup-kvm-host] %s\n' "$*"; }
die() { printf '[setup-kvm-host] ERROR: %s\n' "$*" >&2; exit 1; }

require_linux_kvm() {
  if [[ "$(uname -s)" != "Linux" ]]; then
    die "This script must run on a Linux host with /dev/kvm (detected: $(uname -s))."
  fi
  if [[ ! -e /dev/kvm ]]; then
    die "/dev/kvm is missing. Enable hardware virtualization (VT-x/AMD-V) and load kvm_intel or kvm_amd."
  fi
  if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
    log "Adding current user (${USER}) to kvm group (re-login may be required)..."
    sudo usermod -aG kvm "${USER}" || true
  fi
  log "Verified /dev/kvm device is present."
}

detect_arch() {
  case "$(uname -m)" in
    x86_64)  echo "x86_64-unknown-linux-gnu" ;;
    aarch64) echo "aarch64-unknown-linux-gnu" ;;
    *)       die "Unsupported CPU architecture: $(uname -m)" ;;
  esac
}

install_system_deps() {
  if command -v apt-get >/dev/null 2>&1; then
    log "Installing system packages (libkrun, curl, jq, sqlite3, pkg-config, build-essential, protobuf-compiler)..."
    sudo apt-get update -y
    sudo apt-get install -y --no-install-recommends \
      ca-certificates curl jq git sqlite3 pkg-config build-essential \
      protobuf-compiler python3 python3-yaml libkrun1 || \
    sudo apt-get install -y --no-install-recommends \
      ca-certificates curl jq git sqlite3 pkg-config build-essential \
      protobuf-compiler python3 python3-yaml
  else
    log "Non-apt distro detected; ensure libkrun, sqlite3, jq, git, protobuf-compiler, and python3 are installed."
  fi
}

install_openshell_binaries() {
  local target_triple="$1"
  local tmpdir
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT

  for bin in openshell openshell-prover; do
    if command -v "$bin" >/dev/null 2>&1; then
      local cur
      cur="$("$bin" --version 2>/dev/null || true)"
      if [[ "$cur" == *"${OPENSHELL_VERSION}"* ]]; then
        log "$bin ${OPENSHELL_VERSION} already installed ($(command -v "$bin"))."
        continue
      fi
    fi

    local archive="${bin}-${target_triple}.tar.gz"
    local url="${OPENSHELL_RELEASE_BASE}/${archive}"
    log "Downloading ${bin} v${OPENSHELL_VERSION} from ${url}..."
    curl -fsSL "$url" -o "${tmpdir}/${archive}"
    tar -xzf "${tmpdir}/${archive}" -C "${tmpdir}"
    local extracted
    extracted="$(find "${tmpdir}" -type f -name "${bin}" | head -n1)"
    [[ -n "$extracted" ]] || die "Binary ${bin} not found inside ${archive}"
    sudo install -m 0755 "$extracted" "${INSTALL_DIR}/${bin}"
    log "Installed ${bin} to ${INSTALL_DIR}/${bin}"
  done
}

install_rust_toolchain() {
  if ! command -v rustup >/dev/null 2>&1; then
    log "Installing rustup + Rust ${RUST_TOOLCHAIN_VERSION}..."
    curl -fsSL https://sh.rustup.rs | sh -s -- -y --default-toolchain "${RUST_TOOLCHAIN_VERSION}"
    # shellcheck disable=SC1090
    source "${HOME}/.cargo/env"
  else
    log "Ensuring Rust toolchain ${RUST_TOOLCHAIN_VERSION} is installed..."
    rustup toolchain install "${RUST_TOOLCHAIN_VERSION}" --profile minimal --component rustfmt --component clippy
  fi
}

setup_local_bridge_ip() {
  if ip -4 addr show 2>/dev/null | grep -q '10\.200\.0\.1/'; then
    log "Local test address 10.200.0.1 already configured."
    return
  fi
  log "Creating dummy interface gtc0 with 10.200.0.1/24 for local mock-github + canary collector..."
  sudo ip link add gtc0 type dummy 2>/dev/null || true
  sudo ip addr replace 10.200.0.1/24 dev gtc0
  sudo ip link set gtc0 up
}

build_vendor_tarball() {
  local src_repo="$1"
  [[ -d "$src_repo" ]] || die "SRC_REPO directory not found: $src_repo"
  log "Building offline Cargo vendor tarball at ${VENDOR_TAR} from ${src_repo}..."
  local tmpdir
  tmpdir="$(mktemp -d)"
  (
    cd "$src_repo"
    cargo vendor --locked "$tmpdir/vendor" >/dev/null
  )
  cat > "$tmpdir/config.toml" <<'TOML'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "/tmp/pr/vendor"
TOML
  sudo mkdir -p "$(dirname "$VENDOR_TAR")"
  tar -czf "$tmpdir/gdk-vendor.tar.gz" -C "$tmpdir" vendor config.toml
  sudo install -m 0644 "$tmpdir/gdk-vendor.tar.gz" "$VENDOR_TAR"
  rm -rf "$tmpdir"
  log "Built offline vendor archive: ${VENDOR_TAR}"
}

run_sanity_checks() {
  log "Running strict host readiness checks..."
  local missing=()

  for bin in openshell openshell-prover openshell-gateway openshell-supervisor openshell-driver-vm openclaw opencode rustc cargo sqlite3 jq python3; do
    if ! command -v "$bin" >/dev/null 2>&1; then
      missing+=("binary:$bin")
    fi
  done

  for fpath in \
    "/var/lib/openshell/vm/bzImage" \
    "/var/lib/openshell/vm/openshell-sandbox" \
    "$VENDOR_TAR"; do
    if [[ ! -s "$fpath" ]]; then
      missing+=("file:$fpath")
    fi
  done

  if ! ip -4 addr show 2>/dev/null | grep -q '10\.200\.0\.1/'; then
    missing+=("network:10.200.0.1/24")
  fi

  if [[ "${#missing[@]}" -gt 0 ]]; then
    log "Host is NOT yet ready for full KVM execution. Missing prerequisites:"
    for item in "${missing[@]}"; do
      printf '  - %s\n' "$item"
    done
    cat <<'HELP'

Actionable steps for missing manual prerequisites:
  1. openshell-driver-vm + openshell-supervisor + static musl openshell-sandbox (with vm-init) + guest bzImage (Linux 6.18.x):
     Build from https://github.com/ai-openshell/desktop and https://github.com/ai-openshell/openshell (v0.1.13)
     and place binaries in /usr/local/bin and guest kernel/runtime in /var/lib/openshell/vm/.
  2. Offline vendor archive (/var/lib/openshell/vm/gdk-vendor.tar.gz):
     Re-run this script with: ./scripts/setup-kvm-host.sh --build-vendor-tarball /path/to/macbox-gdk
  3. OpenClaw 2026.12.17 + OpenCode 2.6:
     Install OpenClaw (https://github.com/openclaw/openclaw) and OpenCode (https://opencode.ai/).
HELP
    exit 1
  fi

  ls -l /dev/kvm
  ip -4 -br addr show | grep '10\.200\.0\.1'
  openshell --version
  openshell-prover --version
  rustc --version
  cargo --version
  log "ALL prerequisites verified. Host is ready for Grand Theft Claw KVM MicroVM execution."
}

main() {
  require_linux_kvm
  if [[ "$CHECK_ONLY" -ne 1 ]]; then
    local target_triple
    target_triple="$(detect_arch)"
    install_system_deps
    install_openshell_binaries "${target_triple}"
    install_rust_toolchain
    setup_local_bridge_ip
    if [[ -n "$BUILD_VENDOR_FROM" ]]; then
      build_vendor_tarball "$BUILD_VENDOR_FROM"
    fi
  fi
  run_sanity_checks
}

main "$@"
