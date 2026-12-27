#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# BoxSprite Sentinel — Fly.io Sprites 2 Bootstrap & Deploy Script
# ==============================================================================
# Uses official Fly.io Sprites 2 CLI (`fly sprites` + `sprite-env`) and the
# official Box Sprites Connector (ZERO Box OAuth tokens inside the Sprite!).
#
# Prerequisites (run locally by the owner once signed in to Fly.io Free Plan):
#   1. flyctl v0.5.34+ installed (`curl -L https://fly.io/install.sh | sh`)
#   2. Authenticated (`fly auth login`)
#   3. Box Connector created in Fly.io Dashboard:
#        https://fly.io/dashboard/<ORG>/sprites/connectors -> Add connector -> Box
#      and access policy granted to Sprite prefix `boxsprite-` (deny-by-default).
#
# Usage:
#   FLY_ORG=personal SPRITE_NAME=boxsprite-sentinel ./scripts/deploy_to_sprite.sh
# ==============================================================================

FLY_ORG="${FLY_ORG:-personal}"
SPRITE_NAME="${SPRITE_NAME:-boxsprite-sentinel}"
BOX_INBOX_FOLDER_ID="${BOX_INBOX_FOLDER_ID:-0}"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "==> [1/6] Checking flyctl version..."
fly version

echo "==> [2/6] Creating persistent Sprites 2 microVM '${SPRITE_NAME}' in org '${FLY_ORG}'..."
fly sprites create -o "${FLY_ORG}" "${SPRITE_NAME}" --skip-console || true

echo "==> [3/6] Uploading BoxSprite Sentinel source into Sprite..."
tar -czf /tmp/boxsprite_sentinel_bundle.tar.gz \
  -C "${PROJECT_DIR}" \
  --exclude='.git' \
  --exclude='__pycache__' \
  --exclude='.pytest_cache' \
  --exclude='data' \
  boxsprite requirements.txt pyproject.toml README.md

fly sprites exec -o "${FLY_ORG}" -s "${SPRITE_NAME}" -- sh -lc 'mkdir -p /home/sprite/boxsprite-sentinel/data'
cat /tmp/boxsprite_sentinel_bundle.tar.gz | \
  fly sprites exec -o "${FLY_ORG}" -s "${SPRITE_NAME}" -- sh -lc 'tar -xzf - -C /home/sprite/boxsprite-sentinel'
rm -f /tmp/boxsprite_sentinel_bundle.tar.gz

echo "==> [4/6] Installing Python runtime dependencies inside Sprite..."
fly sprites exec -o "${FLY_ORG}" -s "${SPRITE_NAME}" -- sh -lc '
  cd /home/sprite/boxsprite-sentinel
  python3 -m venv .venv
  .venv/bin/pip install --upgrade pip
  .venv/bin/pip install -r requirements.txt
'

echo "==> [5/6] Verifying Fly Sprites 2 Box Connector discovery (zero secrets in Sprite)..."
fly sprites connectors find box -o "${FLY_ORG}" -s "${SPRITE_NAME}" --json || {
  echo "NOTE: Grant '${SPRITE_NAME}' access to your Box Connector in the Fly.io dashboard:"
  echo "      https://fly.io/dashboard/${FLY_ORG}/sprites/connectors"
}

echo "==> [6/6] Registering supervised HTTP service on port 8080 and creating initial Checkpoint..."
fly sprites exec -o "${FLY_ORG}" -s "${SPRITE_NAME}" -- sh -lc "
  cd /home/sprite/boxsprite-sentinel
  sprite-env service register http --port 8080 --protocol http -- \
    env PYTHONPATH=/home/sprite/boxsprite-sentinel \
        SPRITE_NAME=${SPRITE_NAME} \
        SPRITES_GATEWAY_ORIGIN=http://sprite.internal \
        BOX_INBOX_FOLDER_ID=${BOX_INBOX_FOLDER_ID} \
        BOXSPRITE_DB_PATH=/home/sprite/boxsprite-sentinel/data/boxsprite_sentinel.db \
        BOXSPRITE_WORKSPACE_ROOT=/home/sprite/boxsprite-sentinel \
    /home/sprite/boxsprite-sentinel/.venv/bin/uvicorn \
      boxsprite.app:create_default_app --factory --app-dir /home/sprite/boxsprite-sentinel --host 0.0.0.0 --port 8080
"

# Make dashboard URL public for demo/judging (or omit to keep org-private)
fly sprites config update -o "${FLY_ORG}" "${SPRITE_NAME}" --url-auth public

# Snapshot clean post-deploy Sprite filesystem checkpoint (~300ms CoW snapshot)
fly sprites checkpoint create -o "${FLY_ORG}" -s "${SPRITE_NAME}" \
  --comment "BoxSprite Sentinel initial deployment with zero-secret Box Connector"

echo ""
echo "==> Deployment complete! Your Sprite URL:"
fly sprites url -o "${FLY_ORG}" "${SPRITE_NAME}"
