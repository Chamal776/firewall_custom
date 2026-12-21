#!/usr/bin/env bash
set -Eeuo pipefail
share=/mnt/aegira-backups
secret=/etc/firewallcentral/backup-passphrase
[[ $EUID -eq 0 ]] || exit 1
mountpoint -q "$share" || { echo "No network share mounted at $share; refusing local backup." >&2; exit 1; }
[[ -s "$secret" && $(stat -c %a "$secret") == 600 ]] || { echo "Configure $secret (mode 600) first." >&2; exit 1; }
install -d -m 0700 "$share/aegira"
PYTHONPATH=/opt/firewallcentral python3 - "$share/aegira" "$secret" <<'PY'
import datetime as dt
import sys
from pathlib import Path
from backup_bundle import create, decrypt, inspect
import tempfile
destination=Path(sys.argv[1]); passphrase=Path(sys.argv[2]).read_text().rstrip('\n')
name='Aegira-'+dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'.aegbackup'
file=create(destination/name,passphrase)
with tempfile.TemporaryDirectory() as tmp:
    plain=Path(tmp)/'snapshot.tar.gz'
    decrypt(file,passphrase,plain)
    inspect(plain)
print('Verified encrypted backup:',file)
for old in destination.glob('Aegira-*.aegbackup'):
    if old != file and old.stat().st_mtime < dt.datetime.now().timestamp()-30*86400:
        old.unlink()
PY
