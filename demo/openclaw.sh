#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.openclaw/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"
profile=$(mktemp -d)
trap 'rm -rf -- "$profile"' EXIT
export XDG_CACHE_HOME="$profile/cache"
mkdir -m 700 "$XDG_CACHE_HOME"
export GTC_ROOT="$PWD"
export OPENCLAW_STATE_DIR="$profile" OPENCLAW_CONFIG_PATH="$profile/openclaw.json"
jq -n --arg plugin "$PWD/openclaw-plugin" '{plugins:{allow:["grand-theft-claw"],load:{paths:[$plugin]},entries:{"grand-theft-claw":{enabled:true}}}}' > "$OPENCLAW_CONFIG_PATH"
openclaw gtc "$@"
