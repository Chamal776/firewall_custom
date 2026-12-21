#!/usr/bin/env python3
"""Authenticated encrypted configuration/history backups for Aegira."""
import datetime as dt
import getpass
import hashlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b'AEGIRA-BACKUP-1\n'
FILES = {
    'auth.json': Path('/etc/firewallcentral/auth.json'),
    'policy.json': Path('/var/lib/firewallcentral/policy.json'),
    'domains.json': Path('/etc/firewallcentral/domains.json'),
    'notifications.json': Path('/etc/firewallcentral/notifications.json'),
    'adblock.json': Path('/etc/firewallcentral/adblock.json'),
    'firewallcentral.conf': Path('/etc/dnsmasq.d/firewallcentral.conf'),
    'firewallcentral-block.conf': Path('/etc/dnsmasq.d/firewallcentral-block.conf'),
    'traffic.sqlite3': Path('/var/lib/firewallcentral/traffic.sqlite3'),
}
MAX_EXPORT = 128 * 1024 * 1024
PRE_RESTORE_DIR = Path('/root/firewallcentral-backups')


def derive(passphrase, salt):
    if not isinstance(passphrase, str) or len(passphrase) < 12:
        raise ValueError('Use a backup passphrase of at least 12 characters')
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode())


def snapshot(destination):
    """Write a consistent SQLite copy and allowlisted settings to a private tar."""
    for name in ('auth.json', 'policy.json', 'traffic.sqlite3'):
        if not FILES[name].is_file():
            raise ValueError('Missing required backup source: ' + name)
    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / 'traffic.sqlite3'
        source = sqlite3.connect(FILES['traffic.sqlite3'].resolve().as_uri() + '?mode=ro', uri=True, timeout=10)
        target = sqlite3.connect(database)
        try:
            source.backup(target)
        finally:
            target.close()
            source.close()
        with tarfile.open(destination, 'w:gz') as archive:
            manifest = json.dumps({'format': 1, 'at': dt.datetime.now(dt.timezone.utc).isoformat(),
                                   'files': [name for name, path in FILES.items() if name == 'traffic.sqlite3' or path.is_file()]}).encode()
            info = tarfile.TarInfo('manifest.json'); info.size = len(manifest); info.mode = 0o600
            archive.addfile(info, io.BytesIO(manifest))
            for name, path in FILES.items():
                if name == 'traffic.sqlite3':
                    path = database
                if path.is_file():
                    archive.add(path, arcname=name, recursive=False)


def create(destination, passphrase):
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        plain = Path(tmp) / 'snapshot.tar.gz'
        snapshot(plain)
        if plain.stat().st_size > MAX_EXPORT:
            raise ValueError('Backup exceeds the 128 MiB encrypted export limit')
        salt, nonce = os.urandom(16), os.urandom(12)
        header = MAGIC + salt + nonce
        payload = AESGCM(derive(passphrase, salt)).encrypt(nonce, plain.read_bytes(), header)
        candidate = destination.with_name(destination.name + '.tmp-' + str(os.getpid()))
        try:
            with candidate.open('xb') as f:
                os.chmod(candidate, 0o600)
                f.write(header + payload)
                f.flush(); os.fsync(f.fileno())
            os.replace(candidate, destination)
        finally:
            candidate.unlink(missing_ok=True)
    return destination


def decrypt(source, passphrase, destination):
    data = Path(source).read_bytes()
    if len(data) < len(MAGIC) + 16 + 12 + 16 or not data.startswith(MAGIC):
        raise ValueError('Invalid Aegira backup')
    offset = len(MAGIC)
    salt, nonce = data[offset:offset+16], data[offset+16:offset+28]
    header = data[:offset+28]
    plaintext = AESGCM(derive(passphrase, salt)).decrypt(nonce, data[offset+28:], header)
    Path(destination).write_bytes(plaintext)


def inspect(archive):
    with tarfile.open(archive, 'r:gz') as tar:
        members = tar.getmembers()
        names = [member.name for member in members]
        if len(names) != len(set(names)) or set(names) - (set(FILES) | {'manifest.json'}):
            raise ValueError('Unexpected backup contents')
        if any(not member.isfile() or member.size > MAX_EXPORT for member in members) or sum(m.size for m in members) > MAX_EXPORT:
            raise ValueError('Invalid backup member')
        if not {'manifest.json', 'auth.json', 'policy.json', 'traffic.sqlite3'} <= set(names):
            raise ValueError('Incomplete backup')
        manifest = json.load(tar.extractfile('manifest.json'))
        if manifest.get('format') != 1 or set(manifest.get('files', [])) != set(names) - {'manifest.json'}:
            raise ValueError('Invalid backup manifest')
        return manifest


def restore(source, passphrase):
    """Offline restore, with previous files retained on disk for rollback."""
    if os.geteuid() != 0:
        raise PermissionError('Restore must run with sudo')
    import subprocess
    if subprocess.run(['systemctl', 'is-active', '--quiet', 'firewallcentral.service'], check=False).returncode == 0:
        raise ValueError('Stop firewallcentral.service before restoring its database')
    with tempfile.TemporaryDirectory() as tmp:
        plain = Path(tmp) / 'snapshot.tar.gz'
        decrypt(source, passphrase, plain)
        manifest = inspect(plain)
        stage = Path(tmp) / 'stage'; stage.mkdir()
        with tarfile.open(plain, 'r:gz') as tar:
            for member in tar.getmembers():
                if member.name == 'manifest.json':
                    continue
                (stage / member.name).write_bytes(tar.extractfile(member).read())
        import firewallctl
        data = json.loads((stage / 'policy.json').read_text())
        policy = {**data, 'approved': [firewallctl.valid_mac(x) for x in data.get('approved', [])],
                  'blocked': [firewallctl.valid_mac(x) for x in data.get('blocked', [])],
                  'blocked_ips': [firewallctl.valid_ip(x) for x in data.get('blocked_ips', [])],
                  'rules': [firewallctl.valid_rule(x) for x in data.get('rules', [])],
                  'dos': firewallctl.valid_dos(data.get('dos', {'enabled': False, 'profile': 'balanced'}))}
        if policy.get('mode') not in ('observe', 'allowlist'):
            raise ValueError('Invalid backed-up policy mode')
        with tempfile.NamedTemporaryFile('w', suffix='.nft') as candidate:
            candidate.write(firewallctl.render(policy)); candidate.flush()
            import subprocess
            subprocess.run(['nft', '-c', '-f', candidate.name], check=True)
        con = sqlite3.connect(stage / 'traffic.sqlite3')
        try:
            if con.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                raise ValueError('Backup database integrity check failed')
        finally:
            con.close()
        backup_dir = PRE_RESTORE_DIR / ('pre-restore-' + dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
        backup_dir.mkdir(parents=True, mode=0o700)
        if FILES['traffic.sqlite3'].exists():
            old_db = sqlite3.connect(FILES['traffic.sqlite3'])
            try:
                if old_db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0]:
                    raise ValueError('Current database is busy; stop all Aegira processes before restoring')
            finally:
                old_db.close()
        previously_present = {name for name in manifest['files'] if FILES[name].exists()}
        for name in manifest['files']:
            target = FILES[name]
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                shutil.copy2(target, backup_dir / name)
        changed = []
        try:
            for name in manifest['files']:
                target = FILES[name]
                candidate = target.with_name(target.name + '.restore-' + str(os.getpid()))
                candidate.write_bytes((stage / name).read_bytes())
                candidate.chmod(0o600)
                os.replace(candidate, target)
                changed.append(name)
            for suffix in ('-wal', '-shm'):
                Path(str(FILES['traffic.sqlite3']) + suffix).unlink(missing_ok=True)
            firewallctl.apply(policy)
            subprocess.run(['dnsmasq', '--test'], check=True)
        except Exception:
            for name in changed:
                old = backup_dir / name
                if old.exists():
                    shutil.copy2(old, FILES[name])
                elif name not in previously_present:
                    FILES[name].unlink(missing_ok=True)
            for suffix in ('-wal', '-shm'):
                Path(str(FILES['traffic.sqlite3']) + suffix).unlink(missing_ok=True)
            previous_policy = backup_dir / 'policy.json'
            if previous_policy.exists():
                try:
                    firewallctl.apply(json.loads(previous_policy.read_text()))
                except Exception:
                    pass  # Keep the saved files for manual recovery at the console.
            raise
        return backup_dir


def main():
    if os.geteuid() != 0:
        raise SystemExit('Run with sudo')
    if len(sys.argv) < 3 or sys.argv[1] not in ('create', 'verify', 'restore'):
        raise SystemExit('Usage: sudo python3 backup_bundle.py create|verify|restore FILE')
    action, path = sys.argv[1:3]
    if action == 'create':
        password = getpass.getpass('New backup passphrase (at least 12 characters): ')
        if password != getpass.getpass('Repeat backup passphrase: '):
            raise SystemExit('Passphrases differ')
        print('Created:', create(path, password))
    else:
        password = getpass.getpass('Backup passphrase: ')
        if action == 'verify':
            with tempfile.TemporaryDirectory() as tmp:
                plain = Path(tmp) / 'backup.tar.gz'
                decrypt(path, password, plain)
                print('Verified:', inspect(plain))
        else:
            print('Previous files saved at:', restore(path, password))
            print('Restart dnsmasq and Aegira after reviewing the restored settings.')


if __name__ == '__main__':
    main()
