#!/usr/bin/env bash
set -Eeuo pipefail

APP_DIR="${VESPERDASH_APP_DIR:-/opt/vesperdash/app}"
STATIC_DIR="$APP_DIR/static"
TARGET="$STATIC_DIR/index.html"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_FILE="${VESPERDASH_STATIC_FILE:-$SCRIPT_DIR/static/index.html}"
BACKUP_DIR="/opt/vesperdash/backups"

[[ "$(id -u)" -eq 0 ]] || { echo "Run as root: use sudo." >&2; exit 1; }
[[ -d "$STATIC_DIR" && -f "$TARGET" && ! -L "$TARGET" ]] || { echo "Dashboard static page not found at $TARGET." >&2; exit 1; }

TMP_FILE="$(mktemp "$STATIC_DIR/.index.html.XXXXXX")"
cleanup() { rm -f "$TMP_FILE"; }
trap cleanup EXIT
[[ -f "$SOURCE_FILE" && ! -L "$SOURCE_FILE" ]] || { echo "Local dashboard source not found at $SOURCE_FILE." >&2; exit 1; }
cp -- "$SOURCE_FILE" "$TMP_FILE"

grep -q 'id="patchGameFilter"' "$TMP_FILE"
grep -q 'Free Fire MAX' "$TMP_FILE"
grep -q 'com.dts.freefiremax' "$TMP_FILE"
grep -q 'catalog_mode' "$TMP_FILE"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$BACKUP_DIR"
chown root:root "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
BACKUP="$BACKUP_DIR/dashboard-index.before-ffmax-$STAMP-$$.html"
cp -p "$TARGET" "$BACKUP"
chmod 600 "$BACKUP"

chown --reference="$TARGET" "$TMP_FILE"
chmod --reference="$TARGET" "$TMP_FILE"
mv -f "$TMP_FILE" "$TARGET"
trap - EXIT

echo "Dashboard UI updated (Free Fire MAX filter)."
echo "Previous page backup: $BACKUP"
echo "No dashboard credentials, API data, or service processes were changed."
