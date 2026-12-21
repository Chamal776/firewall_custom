"""Device report reads only the selected MAC and safely renders user fields."""
import datetime as dt
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app
import report


class ReportTests(unittest.TestCase):
    def test_mac_scoping_period_and_html_escaping(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(app, 'DB', Path(folder) / 'traffic.sqlite3'):
            app.init_db()
            mac = 'd6:c5:81:6b:2e:4f'
            today = dt.datetime.now(dt.timezone.utc)
            day = today.date().isoformat()
            old = (today - dt.timedelta(days=90)).date().isoformat()
            with app.db() as con:
                con.execute('INSERT INTO devices(mac,ip,first_seen,last_seen,name,hostname,notes) VALUES(?,?,?,?,?,?,?)',
                            (mac, '10.5.200.100', today.isoformat(), today.isoformat(), '<img src=x onerror=alert(1)>', 'laptop', 'Office <private>'))
                con.execute('INSERT INTO device_ips(mac,address,family,first_seen,last_seen) VALUES(?,?,?,?,?)',
                            (mac, '10.5.200.100', 'IPv4', today.isoformat(), today.isoformat()))
                for target, date, domain, count in ((mac, day, 'one.example.com', 2),
                                                     (mac, old, 'older.example.com', 3),
                                                     ('00:11:22:33:44:55', day, 'other.example.com', 9)):
                    con.execute('INSERT INTO dns_daily(mac,domain,day,first_seen,last_seen,query_count) VALUES(?,?,?,?,?,?)',
                                (target, domain, date, today.timestamp(), today.timestamp(), count))
                con.execute('INSERT INTO daily(mac,day,rx,tx) VALUES(?,?,?,?)', (mac, day, 1000, 2000))
            month = app.device_report_data(mac, 'month')
            self.assertEqual(month['domain_count'], 1)
            self.assertEqual(month['traffic'][0]['bytes'], 3000)
            year = app.device_report_data(mac, 'year')
            self.assertEqual(year['domain_count'], 2)
            self.assertEqual(sum(row['requests'] for row in year['dns_days']), 5)
            output = report.render(year, 'test-nonce', logo_bytes=b'\x89PNG\r\n\x1a\noriginal-logo')
            self.assertIn('&lt;img src=x onerror=alert(1)&gt;', output)
            self.assertNotIn('other.example.com', output)
            self.assertIn('older.example.com', output)
            self.assertIn('IP Address History', output)
            self.assertIn('Print / Save As PDF', output)
            self.assertIn('Switch To Light Mode', output)
            self.assertIn('body.light .page', output)
            self.assertIn('@page{size:A4;margin:0}', output)
            self.assertIn('data:image/png;base64,', output)
            self.assertEqual(output.count('data:image/png;base64,'), 1)
            self.assertIn('RSC - Central National Water Supply &amp; Drainage Board', output)
            self.assertIn('Page 1 / 6', output)
            self.assertNotIn('10.5.200.200', output)
            with self.assertRaisesRegex(ValueError, 'period'):
                app.device_report_data(mac, 'all')
            with self.assertRaisesRegex(ValueError, 'MAC'):
                app.device_report_data('bad', 'year')
            with self.assertRaisesRegex(LookupError, 'not found'):
                app.device_report_data('00:11:22:33:44:55', 'year')

    def test_long_domain_table_has_numbered_pages_and_last_row(self):
        data = {'device': {'mac': '00:11:22:33:44:55', 'name': 'Laptop'},
                'period': 'year', 'dns_days': [], 'dns_trend': [], 'traffic': [],
                'ips': [], 'manufacturer': 'Unknown', 'type': 'Laptop',
                'generated': 'Now', 'domain_count': 38,
                'domains': [{'domain': f'site{i}.example.com', 'requests': 1,
                             'first_seen': 1, 'last_seen': 2} for i in range(38)]}
        output = report.render(data, 'nonce', logo_bytes=b'')
        self.assertEqual(output.count('<section class="page'), 9)
        self.assertIn('Page 9 / 9', output)
        self.assertIn('site37.example.com', output)

    def test_bundled_original_png_exceeds_old_limit_but_renders_once(self):
        logo=Path(__file__).with_name('aegira-report-logo.png').read_bytes()
        self.assertGreater(len(logo), 2_000_000)
        data={'device': {'mac': '00:11:22:33:44:55'}, 'period': 'week',
              'dns_days': [], 'dns_trend': [], 'traffic': [], 'ips': [],
              'manufacturer': 'Unknown', 'type': 'Unknown',
              'generated': 'Now', 'domain_count': 0, 'domains': []}
        output=report.render(data,'nonce',logo_bytes=logo)
        self.assertIn('Aegira original logo',output)
        self.assertNotIn('<span class="mark">A</span>',output)
        self.assertEqual(output.count('data:image/png;base64,'),1)


if __name__ == '__main__':
    unittest.main()
