import json
import os
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

import backup_bundle
import insights


class InsightsTests(unittest.TestCase):
    def test_direct_dns_bypass_and_local_resolver(self):
        ethernet = bytes.fromhex('00112233445566778899aabb0800')
        ip = bytearray(20)
        ip[0] = 0x45
        ip[9] = 17
        ip[12:16] = bytes([10, 5, 200, 100])
        ip[16:20] = bytes([8, 8, 8, 8])
        packet = ethernet + ip + struct.pack('!HHHH', 49152, 53, 8, 0)
        self.assertEqual(insights.dns_destination(packet), ('8.8.8.8', 'UDP', 53))
        self.assertIsNone(insights.dns_destination(packet[:30]))
        local = packet[:30] + bytes([10, 5, 200, 201]) + packet[34:]
        self.assertIsNone(insights.dns_destination(local))

    def test_policy_explanation_respects_order_and_allowlist(self):
        policy = {'mode': 'allowlist', 'blocked': [], 'blocked_ips': [],
                  'approved': ['aa:bb:cc:dd:ee:ff'], 'rules': [{
                      'id': 'f'*32, 'name': 'Web block', 'family': 'ipv4', 'enabled': True,
                      'direction': 'outbound', 'action': 'drop', 'protocol': 'tcp',
                      'source': 'any', 'destination': '1.1.1.0/24', 'port': 443}]}
        args = ('10.5.200.100', '1.1.1.1', 'tcp', 443)
        self.assertEqual(insights.explain_policy(policy, *args, mac='aa:bb:cc:dd:ee:ff')['rule'], 'f'*32)
        self.assertEqual(insights.explain_policy(policy, *args, mac='00:11:22:33:44:55')['reason'],
                         'The source MAC is not approved by the allowlist.')
        self.assertEqual(insights.explain_policy(policy, *args, mac='aa:bb:cc:dd:ee:ff', direction='inbound')['verdict'], 'allowed')

    def test_incidents_group_only_same_window_and_endpoints(self):
        rows = [{'at': '2026-12-21T01:01:00+00:00', 'signature': 'Test', 'src': 'a', 'dst': 'b'},
                {'at': '2026-12-21T01:02:00+00:00', 'signature': 'Test', 'src': 'a', 'dst': 'b'},
                {'at': '2026-12-21T01:20:00+00:00', 'signature': 'Test', 'src': 'a', 'dst': 'b'}]
        self.assertEqual([x['count'] for x in insights.group_incidents(rows)], [1, 2])

    def test_backup_authenticated_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            con = sqlite3.connect(root / 'traffic.sqlite3')
            con.execute('CREATE TABLE devices(mac TEXT)')
            con.execute('INSERT INTO devices VALUES(?)', ('aa:bb:cc:dd:ee:ff',))
            con.commit(); con.close()
            (root / 'policy.json').write_text(json.dumps({'mode': 'observe'}))
            (root / 'auth.json').write_text(json.dumps({'hash': 'test'}))
            files = {name: root / name for name in backup_bundle.FILES}
            with patch.dict(backup_bundle.FILES, files, clear=True):
                encrypted = backup_bundle.create(root / 'backup.aegbackup', 'a-long-unique-passphrase')
                plain = root / 'decrypted.tar.gz'
                backup_bundle.decrypt(encrypted, 'a-long-unique-passphrase', plain)
                self.assertEqual(set(backup_bundle.inspect(plain)['files']), {'auth.json', 'policy.json', 'traffic.sqlite3'})
                altered = bytearray(encrypted.read_bytes()); altered[-1] ^= 1
                (root / 'tampered.aegbackup').write_bytes(altered)
                with self.assertRaises(Exception):
                    backup_bundle.decrypt(root / 'tampered.aegbackup', 'a-long-unique-passphrase', plain)
                (root / 'auth.json').write_text('changed')
                with patch.object(backup_bundle, 'PRE_RESTORE_DIR', root / 'old'), \
                     patch('backup_bundle.os.geteuid', return_value=0, create=True), \
                     patch('subprocess.run', side_effect=lambda args, **kw: SimpleNamespace(returncode=3 if args[0]=='systemctl' else 0)), \
                     patch('firewallctl.apply'):
                    before = backup_bundle.restore(encrypted, 'a-long-unique-passphrase')
                self.assertEqual(json.loads((root / 'auth.json').read_text()), {'hash': 'test'})
                self.assertEqual((before / 'auth.json').read_text(), 'changed')


if __name__ == '__main__':
    unittest.main()
