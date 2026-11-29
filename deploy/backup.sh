#!/usr/bin/env bash
# Consistent backup of the SecAnalyst database.
#
# Uses VACUUM INTO, which is safe while the app is running. Never copy the
# live .db / .db-wal files directly: the copy can be torn.
#
# Backups contain vulnerability and incident data. Keep them as protected as
# the server itself, and copy them off the box with your normal backup tool.
set -euo pipefail

DB="${DATABASE_PATH:-/var/lib/secanalyst/secanalyst.db}"
DEST="${BACKUP_DIR:-/var/backups/secanalyst}"
KEEP_DAYS="${KEEP_DAYS:-14}"

umask 077
mkdir -p "$DEST"
OUT="$DEST/secanalyst-$(date +%F-%H%M).db"

sqlite3 "$DB" "VACUUM INTO '$OUT'"

# Refuse to keep a backup that does not verify.
if [ "$(sqlite3 "$OUT" 'PRAGMA integrity_check')" != "ok" ]; then
    echo "Backup $OUT failed its integrity check" >&2
    rm -f "$OUT"
    exit 1
fi

find "$DEST" -name 'secanalyst-*.db' -mtime +"$KEEP_DAYS" -delete
echo "Backup written to $OUT"
