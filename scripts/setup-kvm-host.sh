#!/usr/bin/env bash
# Grand Theft Claw: Linux /dev/kvm Host Setup Script
# Installs and verifies pinned OpenShell 0.1.13, openshell-prover 0.1.13,
# libkrun KVM runtime prerequisites, and Rust 1.88.0 toolchain.
set -euo pipefail

OPENSHELL_VERSION="${OPENSHELL_VERSION:-0.1.13}"
RUST_TOOLCHAIN_VERSION="${RUST_TOOLCHAIN_VERSION:-1.88.0}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
OPENSHELL_RELEASE_BASE="${OPENSHELL_RELEASE_BASE:-https://github.com/NVIDIA/OpenShell/releases/download/v${OPENSHELL_VERSION}}"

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

run_sanity_checks() {
  log "Running host sanity checks..."
  ls -l /dev/kvm
  ip -4 -br addr show | grep '10\.200\.0\.1' || log "WARNING: 10.200.0.1 not configured on host."
  ldconfig -p 2>/dev/null | grep -i libkrun || log "WARNING: libkrun not found in ldconfig cache; ensure OpenShell bundled libkrun or system libkrun is available."
  openshell --version
  openshell-prover --version
  rustc --version
  cargo --version
  log "Sanity checks complete. Host is ready for Grand Theft Claw KVM MicroVM execution."
}

main() {
  require_linux_kvm
  local target_triple
  target_triple="$(detect_arch)"
  install_system_deps
  install_openshell_binaries "${target_triple}"
  install_rust_toolchain
  setup_local_bridge_ip
  run_sanity_checks
}

main "$@"
