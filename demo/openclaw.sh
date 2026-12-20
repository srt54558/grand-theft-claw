#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
profile=$(mktemp -d)
trap 'rm -rf -- "$profile"' EXIT
export XDG_CACHE_HOME="$profile/cache"
mkdir -m 700 "$XDG_CACHE_HOME"
export OPENCLAW_STATE_DIR="$profile" OPENCLAW_CONFIG_PATH="$profile/openclaw.json"
jq -n --arg plugin "$PWD/openclaw-plugin" '{plugins:{allow:["cleanroom-airlock"],load:{paths:[$plugin]},entries:{"cleanroom-airlock":{enabled:true}}}}' > "$OPENCLAW_CONFIG_PATH"
openclaw airlock "$@"
