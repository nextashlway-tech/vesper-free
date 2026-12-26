#!/usr/bin/env bash
set -Eeuo pipefail

MODE="${1:---keep-current-credentials}"
case "$MODE" in
  --keep-current-credentials|--rotate-credentials) ;;
  *) echo "Usage: bash vesperdash/deploy_from_vps.sh [--keep-current-credentials|--rotate-credentials]" >&2; exit 2 ;;
esac

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
[[ "$(id -u)" -ne 0 ]] || fail "Run as your normal VPS user, without sudo; this script invokes sudo only for deployment."
[[ -r /dev/tty && -w /dev/tty ]] || fail "Run from an interactive VPS terminal."
for command in git sudo python3 realpath; do command -v "$command" >/dev/null || fail "Required command not found: $command"; done

SCRIPT_PATH="$(realpath -e -- "$0")"
SCRIPT_DIR="$(dirname -- "$SCRIPT_PATH")"
DEFAULT_REPO_DIR="$(realpath -e -- "$SCRIPT_DIR/..")"
REPO_DIR="$(realpath -e -- "${VESPERDASH_REPO_DIR:-$DEFAULT_REPO_DIR}")" || fail "Repository clone not found."
REPO_ROOT="$(git -C "$REPO_DIR" rev-parse --show-toplevel 2>/dev/null)" || fail "VESPERDASH_REPO_DIR is not a Git checkout."
[[ "$(realpath -e -- "$REPO_ROOT")" == "$REPO_DIR" ]] || fail "VESPERDASH_REPO_DIR must be the root of the repository clone."
[[ "$(git -C "$REPO_ROOT" branch --show-current)" == "main" ]] || fail "Check out the main branch before running this update."

REMOTE_URL="$(git -C "$REPO_ROOT" remote get-url origin 2>/dev/null)" || fail "Git remote origin is not configured."
if ! printf '%s' "$REMOTE_URL" | python3 -c '
import sys
from urllib.parse import urlparse
raw = sys.stdin.read().strip()
host = ""
path = ""
if raw.startswith("git@") and ":" in raw:
    host, path = raw.split("@", 1)[1].split(":", 1)
elif raw.startswith("ssh://") or raw.startswith("https://"):
    parsed = urlparse(raw)
    host, path = parsed.hostname or "", parsed.path.lstrip("/")
path = path.removesuffix(".git").strip("/")
raise SystemExit(0 if host.lower() == "github.com" and path.lower() == "bilalslaoui2098-hub/extrenal" else 1)
'; then
  fail "origin must point to the private bilalslaoui2098-hub/extrenal GitHub repository."
fi
[[ -z "$(git -C "$REPO_ROOT" status --porcelain)" ]] || fail "Working tree is not clean; commit or save local changes before updating."

BEFORE="$(git -C "$REPO_ROOT" rev-parse HEAD)"
printf 'Fetching the private repository using the configured GitHub authentication…\n'
git -C "$REPO_ROOT" fetch --quiet origin main
git -C "$REPO_ROOT" merge --ff-only origin/main
AFTER="$(git -C "$REPO_ROOT" rev-parse HEAD)"
if [[ "$BEFORE" != "$AFTER" && "${VESPERDASH_REEXEC_AFTER_PULL:-0}" != "1" ]]; then
  export VESPERDASH_REEXEC_AFTER_PULL=1
  exec bash "$SCRIPT_PATH" "$MODE"
fi

SOURCE_DIR="$REPO_ROOT/vesperdash"
[[ -f "$SOURCE_DIR/deploy_update.sh" && -f "$SOURCE_DIR/reset_dashboard_admin.sh" ]] || fail "Updated VesperDash deployment scripts were not found in the checkout."
if [[ "$MODE" == "--keep-current-credentials" ]]; then
  KEEP_CREDENTIALS=1
else
  KEEP_CREDENTIALS=0
fi

printf '\nDeploying the updated site. It will preserve /opt/vesperdash/data and back up the current application.\n'
sudo env \
  "VESPERDASH_SOURCE_DIR=$SOURCE_DIR" \
  "VESPERDASH_KEEP_EXISTING_CREDENTIALS=$KEEP_CREDENTIALS" \
  bash "$SOURCE_DIR/deploy_update.sh"

printf '\nGenerating and verifying a new dashboard admin username/password…\n'
sudo env VESPERDASH_APP_DIR=/opt/vesperdash/app bash "$SOURCE_DIR/reset_dashboard_admin.sh"
printf '\nSite update and dashboard admin password reset completed.\n'
