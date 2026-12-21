import importlib.util
import datetime as dt
import hashlib
import json
import pathlib
import socket
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import app
import firewallctl
import dns_filter


class CoreTests(unittest.TestCase):
    def test_manual_site_block_covers_https_records_and_subdomains(self):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder:
            base=pathlib.Path(folder)
            domains=base/'domains.json'; config=base/'block.conf'
            domains.write_text('["youtube.com"]')
            with patch.object(app,'DOMAINS',domains), patch.object(app,'DNS_CONFIG',config), \
                 patch.object(app.subprocess,'run',return_value=None):
                app.change_domain('block-domain','youtube.com')
                self.assertEqual(config.read_text(),
                    '# Managed by FirewallCentral\naddress=/youtube.com/#\nlocal=/youtube.com/\n')

    def test_ad_list_parsing_and_allowlist(self):
        sample = b'0.0.0.0 ads.example.org tracker.example.org\n127.0.0.1 metrics.example.org\n0.0.0.0 localhost\n'
        with self.assertRaisesRegex(ValueError, 'unexpectedly small'):
            dns_filter.parse_hosts(sample)
        large=b''.join(f'0.0.0.0 ad{i}.example.org\n'.encode() for i in range(1000))
        self.assertEqual(len(dns_filter.parse_hosts(large)),1000)
        self.assertTrue(dns_filter._excluded('sub.ads.example.org', ['ads.example.org']))
        self.assertFalse(dns_filter._excluded('notads.example.org', ['ads.example.org']))
        self.assertEqual(dns_filter.valid_domain('Example.COM.'), 'example.com')

    def test_ad_filter_apply_and_restart_rollback(self):
        import tempfile
        import subprocess
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder:
            base = pathlib.Path(folder)
            paths = {'SOURCE':base/'source', 'HOSTS':base/'hosts',
                     'CONFIG':base/'config', 'STATE':base/'state'}
            from contextlib import ExitStack
            with ExitStack() as stack:
                for key, value in paths.items():
                    stack.enter_context(patch.object(dns_filter, key, value))
                stack.enter_context(patch.object(dns_filter.subprocess, 'run', return_value=None))
                data = {'enabled':True,'allow':['safe.example.org'],'last_update':'2026-11-20T00:00:00+00:00'}
                dns_filter.apply(data, ['ads.example.org','safe.example.org','sub.safe.example.org'])
                self.assertIn('ads.example.org', paths['HOSTS'].read_text())
                self.assertNotIn('safe.example.org', paths['HOSTS'].read_text())
                disabled=dns_filter.apply({'enabled':False,'allow':['safe.example.org']}, ['ads.example.org','safe.example.org'])
                self.assertEqual(disabled['active_count'],0)
                self.assertNotIn('addn-hosts=', paths['CONFIG'].read_text())
                dns_filter.apply(data, ['ads.example.org','safe.example.org','sub.safe.example.org'])
                before={name:path.read_bytes() for name,path in paths.items()}
            with ExitStack() as stack:
                for key,value in paths.items():
                    stack.enter_context(patch.object(dns_filter,key,value))
                failed = subprocess.CalledProcessError(1,['systemctl','restart','dnsmasq'])
                def restart(command, **kwargs):
                    if command[0]=='systemctl' and kwargs.get('check'):
                        raise failed
                    return subprocess.CompletedProcess(command,0,stdout='',stderr='')
                stack.enter_context(patch.object(dns_filter.subprocess,'run',side_effect=restart))
                with self.assertRaisesRegex(ValueError, 'DNS update rolled back'):
                    dns_filter.apply({'enabled':False,'allow':[]}, ['ads.example.org'])
            self.assertEqual(before,{name:path.read_bytes() for name,path in paths.items()})

    def test_returning_device_keeps_profile_and_replaces_old_ip(self):
        import tempfile
        import time
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder:
            db = pathlib.Path(folder) / "data.db"
            with patch.object(app, "DB", db), patch.object(app, "NOTIFY", pathlib.Path(folder)/"notify.json"):
                app.init_db()
                mac = "00:11:22:33:44:55"
                old = (dt.datetime.now(dt.timezone.utc)-dt.timedelta(minutes=2)).isoformat()
                with app.db() as con:
                    con.execute("INSERT INTO devices(mac,ip,first_seen,last_seen,rx,tx,name,type_override,device_group,notes) VALUES(?,?,?,?,?,?,?,?,?,?)",
                                (mac,"10.5.200.100",old,old,400,200,"Accounts laptop","Laptop","Staff","Desk 4"))
                app.pending[mac] = [900, 100, "10.5.200.101", "laptop-new", "test", "2001:db8::101"]
                with patch.object(app, "FLUSH_TICK", time.monotonic()-3):
                    app.flush()
                with app.db() as con:
                    rows=con.execute("SELECT mac,ip,name,type_override,device_group,notes,rx,tx,ipv6 FROM devices").fetchall()
                    self.assertEqual(len(rows),1)
                    self.assertEqual(tuple(rows[0]),(mac,"10.5.200.101","Accounts laptop","Laptop","Staff","Desk 4",1300,300,"2001:db8::101"))
                    self.assertEqual(con.execute("SELECT COUNT(*) FROM events WHERE kind='device returned'").fetchone()[0],1)
                    addresses = con.execute("SELECT address,family FROM device_ips WHERE mac=? ORDER BY address", (mac,)).fetchall()
                    self.assertEqual([tuple(row) for row in addresses],
                                     [("10.5.200.101", "IPv4"), ("2001:db8::101", "IPv6")])
                app.pending[mac] = [30, 10, "10.5.200.102", None, None, None]
                app.flush()
                with app.db() as con:
                    self.assertEqual(con.execute("SELECT COUNT(*) FROM devices WHERE mac=?", (mac,)).fetchone()[0],1)
                    self.assertEqual(con.execute("SELECT name FROM devices WHERE mac=?", (mac,)).fetchone()[0],"Accounts laptop")
                    addresses = con.execute("SELECT address FROM device_ips WHERE mac=? AND family='IPv4' ORDER BY address", (mac,)).fetchall()
                    self.assertEqual([row[0] for row in addresses], ["10.5.200.101", "10.5.200.102"])

    def test_usage_history_retains_30_utc_days_and_preserves_identity(self):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder:
            database = pathlib.Path(folder) / "data.db"
            with patch.object(app, "DB", database):
                app.init_db()
                today = dt.datetime.now(dt.timezone.utc).date()
                mac = "00:11:22:33:44:55"
                with app.db() as con:
                    con.execute("INSERT INTO devices(mac,ip,first_seen,last_seen,rx,tx,name) VALUES(?,?,?,?,?,?,?)",
                                (mac, "10.5.200.100", today.isoformat(), today.isoformat(), 900, 200, "Laptop"))
                    for age, amount in ((29, 20), (30, 300), (0, 80)):
                        con.execute("INSERT INTO daily(mac,day,rx,tx) VALUES(?,?,?,?)",
                                    (mac, (today-dt.timedelta(days=age)).isoformat(), amount, 0))
                    con.execute("INSERT INTO device_ips(mac,address,family,first_seen,last_seen) VALUES(?,?,?,?,?)",
                                (mac,"10.5.200.9","IPv4",(today-dt.timedelta(days=31)).isoformat(),
                                 (today-dt.timedelta(days=31)).isoformat()))
                app.init_db()
                with app.db() as con:
                    rows = con.execute("SELECT day,rx FROM daily ORDER BY day").fetchall()
                    self.assertEqual([row[1] for row in rows], [20, 80])
                    self.assertEqual(tuple(con.execute("SELECT name,ip,rx,tx FROM devices").fetchone()),
                                     ("Laptop", "10.5.200.100", 900, 200))
                    self.assertEqual(con.execute("SELECT COUNT(*) FROM device_ips").fetchone()[0], 1)
                    self.assertEqual(app.device_ip_history(mac)[0]["address"], "10.5.200.100")

    def test_device_session_resets_after_five_minutes_inactive(self):
        import tempfile
        import time
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder:
            mac = "00:11:22:33:44:55"
            with patch.object(app, "DB", pathlib.Path(folder)/"data.db"), \
                 patch.object(app, "NOTIFY", pathlib.Path(folder)/"notify.json"):
                app.init_db()
                old = (dt.datetime.now(dt.timezone.utc)-dt.timedelta(minutes=6)).isoformat()
                with app.db() as con:
                    con.execute("INSERT INTO devices(mac,ip,first_seen,last_seen,rx,tx,name,session_start,session_rx,session_tx) VALUES(?,?,?,?,?,?,?,?,?,?)",
                                (mac, "10.5.200.100", old, old, 900, 200, "Laptop", old, 900, 200))
                app.pending[mac] = [10, 20, "10.5.200.100", None, None, None]
                with patch.object(app, "FLUSH_TICK", time.monotonic()-3):
                    app.flush()
                with app.db() as con:
                    row = con.execute("SELECT session_start,session_rx,session_tx,name FROM devices WHERE mac=?", (mac,)).fetchone()
                    self.assertNotEqual(row[0], old)
                    self.assertEqual(tuple(row[1:]), (10, 20, "Laptop"))
                app.pending[mac] = [5, 7, "10.5.200.100", None, None, None]
                app.flush()
                with app.db() as con:
                    row2 = con.execute("SELECT session_start,session_rx,session_tx FROM devices WHERE mac=?", (mac,)).fetchone()
                    self.assertEqual(tuple(row2), (row[0], 15, 27))

    def test_password_login_session_and_expiration(self):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder:
            auth=pathlib.Path(folder)/"auth.json"
            salt=bytes.fromhex("11"*16)
            auth.write_text(json.dumps({"salt":salt.hex(),"hash":hashlib.pbkdf2_hmac("sha256",b"example-secret",salt,350_000).hex()}))
            with patch.object(app,"AUTH",auth):
                self.assertTrue(app.verify_password("admin","example-secret"))
                self.assertFalse(app.verify_password("admin","wrong"))
            token=app.create_session()
            self.assertTrue(app.session_valid(token))
            self.assertFalse(app.session_valid("invalid"))
            app.SESSIONS[token]=0
            self.assertFalse(app.session_valid(token))

    def test_existing_ipv6_ip_migrates_without_losing_profile(self):
        import tempfile
        import sqlite3
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder:
            db=pathlib.Path(folder)/"data.db"
            con=sqlite3.connect(db)
            with con:
                con.execute("CREATE TABLE devices(mac TEXT PRIMARY KEY, ip TEXT, first_seen TEXT, last_seen TEXT, rx INTEGER, tx INTEGER, name TEXT)")
                con.execute("INSERT INTO devices VALUES('00:11:22:33:44:55','2001:db8::1','2026-11-19','2026-11-20',100,50,'Router A')")
            con.close()
            with patch.object(app,"DB",db):
                app.init_db()
                with app.db() as con:
                    row=con.execute("SELECT ip,ipv6,name,rx,tx FROM devices").fetchone()
                    self.assertEqual(tuple(row),(None,"2001:db8::1","Router A",100,50))
                app.init_db()
                with app.db() as con:
                    self.assertEqual(con.execute("SELECT ipv6 FROM devices").fetchone()[0],"2001:db8::1")

    def test_unspecified_address_removed_without_deleting_device(self):
        import tempfile
        import sqlite3
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as folder:
            database=pathlib.Path(folder)/"data.db"
            con=sqlite3.connect(database)
            with con:
                con.execute("CREATE TABLE devices(mac TEXT PRIMARY KEY, ip TEXT, first_seen TEXT, last_seen TEXT, rx INTEGER, tx INTEGER, name TEXT)")
                con.execute("INSERT INTO devices VALUES('30:56:0f:5b:42:b1','0.0.0.0','2026-11-19','2026-11-19',0,20685,'Laptop')")
            con.close()
            with patch.object(app,"DB",database):
                app.init_db()
                with app.db() as con:
                    row=con.execute("SELECT mac,ip,name,tx FROM devices").fetchone()
                    self.assertEqual(tuple(row),('30:56:0f:5b:42:b1',None,'Laptop',20685))

    def test_device_type_inference_is_conservative(self):
        self.assertEqual(app.infer_type("office-router",None),"Router")
        self.assertEqual(app.infer_type("workstation-12","MSFT 5.0"),"PC")
        self.assertEqual(app.infer_type("iPhone-17",None),"Phone")
        self.assertEqual(app.infer_type(None,None,"Apple Inc."),"Unknown")
        self.assertEqual(app.infer_type(None,None,"MikroTik"),"Router")

    def test_ipv4_rule_render_and_validation(self):
        r = firewallctl.valid_rule({"direction":"outbound","action":"drop","protocol":"tcp",
            "source":"10.5.200.100/32","destination":"203.0.113.0/24","port":"443"})
        state={"mode":"observe","approved":[],"blocked":[],"rules":[r]}
        text=firewallctl.render(state)
        self.assertIn('ip saddr 10.5.200.100/32 ip daddr 203.0.113.0/24 ip protocol tcp tcp dport 443 counter drop',text)
        with self.assertRaises(ValueError):
            firewallctl.valid_rule({"source":"10.5.0.0/16; flush ruleset"})
        with self.assertRaises(ValueError):
            firewallctl.valid_rule({"protocol":"any","port":443})

    def test_ipv6_rule_and_disabled_state(self):
        from unittest.mock import patch
        rule=firewallctl.valid_rule({"family":"ipv6","source":"2001:db8::1/128",
            "destination":"2001:db8:1::/64","protocol":"tcp","port":443})
        policy={"mode":"observe","approved":[],"blocked":[],"blocked_ips":[],"rules":[rule]}
        self.assertIn("ip6 saddr 2001:db8::1/128",firewallctl.render(policy))
        with patch.object(firewallctl,"read_state",return_value=policy), patch.object(firewallctl,"apply"):
            firewallctl.command(["toggle-rule",rule["id"]])
        self.assertFalse(policy["rules"][0]["enabled"])
        self.assertNotIn('comment "rule:'+rule["id"]+'"',firewallctl.render(policy))
        with self.assertRaises(ValueError):
            firewallctl.valid_rule({"family":"ipv6","source":"10.5.0.0/16"})

    def test_ip_blocks_are_scoped_to_protected_devices(self):
        state={"mode":"observe","approved":[],"blocked":[],"blocked_ips":["10.5.200.100","2001:db8::10"],"rules":[]}
        rendered=firewallctl.render(state)
        self.assertIn('iifname "enp4s0" ether type ip ip saddr @blocked_ipv4 counter drop',rendered)
        self.assertIn('iifname "enp3s0" oifname "enp4s0" ether type ip ip daddr @blocked_ipv4 counter drop',rendered)
        self.assertIn('iifname "enp4s0" ether type ip6 ip6 saddr @blocked_ipv6 counter drop',rendered)
        self.assertIn('iifname "enp3s0" oifname "enp4s0" ether daddr @blocked_macs counter drop',rendered)
        with self.assertRaises(ValueError):
            firewallctl.valid_ip("10.5.200.100; flush ruleset")

    def test_dhcp_device_identity_and_type(self):
        import struct
        ethernet = bytes.fromhex("ffffffffffff0011223344550800")
        ipv4 = bytearray(20)
        ipv4[0] = 0x45
        ipv4[9] = 17
        udp = struct.pack("!HHHH", 68, 67, 0, 0)
        options = bytes([12, 6]) + b"iPhone" + bytes([60, 7]) + b"android" + bytes([255])
        frame = ethernet + ipv4 + udp + bytes(236) + bytes.fromhex("63825363") + options
        name, vendor_class = app.dhcp_identity(frame)
        self.assertEqual((name, vendor_class), ("iPhone", "android"))
        self.assertEqual(app.infer_type(name, vendor_class), "Phone")
        self.assertEqual(app.infer_type(None, None), "Unknown")

    def test_existing_device_history_survives_upgrade(self):
        import sqlite3
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "traffic.sqlite3"
            con = sqlite3.connect(path)
            con.execute("CREATE TABLE devices(mac TEXT PRIMARY KEY, ip TEXT, first_seen TEXT, last_seen TEXT, rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0)")
            con.execute("INSERT INTO devices VALUES('00:11:22:33:44:55','10.5.200.100','2026-11-18','2026-11-18',1234,5678)")
            con.commit()
            con.close()
            with patch.object(app, "DB", path):
                app.init_db()
                app.update_device("00:11:22:33:44:55", "Office laptop", "Laptop")
                with app.db() as upgraded:
                    row = upgraded.execute("SELECT name,type_override,rx,tx FROM devices").fetchone()
                    self.assertEqual(tuple(row), ("Office laptop", "Laptop", 1234, 5678))

    def test_background_notification_queue(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(app, "DB", Path(tmp)/"traffic.sqlite3"), patch.object(app, "NOTIFY", Path(tmp)/"notifications.json"):
                app.init_db()
                with self.assertRaises(ValueError):
                    app.set_notification_config({"enabled":True,"url":"http://example.com/hook","kinds":["new device"]})
                app.set_notification_config({"enabled":True,"url":"https://example.com/hook","kinds":["new device"]})
                app.event("new device","00:11:22:33:44:55")
                app.event("policy change","observe")
                with app.db() as con:
                    self.assertEqual(con.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0],1)

    def test_rule_hit_counter_parsing(self):
        import json
        from types import SimpleNamespace
        from unittest.mock import patch
        sample={"nftables":[{"rule":{"comment":"rule:"+"a"*32,
            "expr":[{"counter":{"packets":9,"bytes":4096}},{"drop":None}]}}]}
        with patch.object(app.subprocess,"run",return_value=SimpleNamespace(stdout=json.dumps(sample))):
            self.assertEqual(app.rule_hits()["a"*32],{"packets":9,"bytes":4096})

    def test_local_ssh_tunnel_origin(self):
        self.assertTrue(app.valid_browser_origin("http://127.0.0.1:18787", "127.0.0.1:18787"))
        self.assertTrue(app.valid_browser_origin("http://localhost:8787", "localhost:8787"))
        self.assertTrue(app.valid_browser_origin("https://10.5.200.200:8443", "10.5.200.200:8443"))
        self.assertFalse(app.valid_browser_origin("http://10.5.200.200:8443", "10.5.200.200:8443"))
        self.assertFalse(app.valid_browser_origin("http://evil.example", "127.0.0.1:18787"))
        self.assertFalse(app.valid_browser_origin("http://127.0.0.1:18788", "127.0.0.1:18787"))
    def test_mac_validation_rejects_nft_injection(self):
        self.assertEqual(firewallctl.valid_mac("AA:BB:CC:DD:EE:FF"),
                         "aa:bb:cc:dd:ee:ff")
        with self.assertRaises(ValueError):
            firewallctl.valid_mac("aa:bb:cc:dd:ee:ff; flush ruleset")

    def test_ipv4_accounting_direction(self):
        eth = bytes.fromhex("aabbccddeeff0011223344550800")
        ip = bytearray(20)
        ip[12:16] = socket.inet_aton("10.5.200.100")
        ip[16:20] = socket.inet_aton("1.1.1.1")
        incoming = app.packet_info(eth + ip, False)
        self.assertEqual(incoming[:2], ("00:11:22:33:44:55", "10.5.200.100"))
        outgoing = app.packet_info(eth + ip, True)
        self.assertEqual(outgoing[:2], ("aa:bb:cc:dd:ee:ff", "1.1.1.1"))

    def test_allowlist_gate_only_protected_port(self):
        rule = firewallctl.render({"mode": "allowlist",
            "approved": ["00:11:22:33:44:55"], "blocked": []})
        self.assertIn('iifname "enp4s0" ether saddr != @approved_macs', rule)
        self.assertIn("00:11:22:33:44:55", rule)
        self.assertNotIn('iifname "enp3s0" ether saddr != @approved_macs', rule)


if __name__ == "__main__":
    unittest.main()
