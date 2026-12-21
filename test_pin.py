import pathlib
import tempfile
import unittest
from unittest.mock import patch

import app


class DevicePinTests(unittest.TestCase):
    def test_pin_persists_on_mac_across_ip_change(self):
        with tempfile.TemporaryDirectory() as directory:
            database = pathlib.Path(directory) / 'devices.sqlite3'
            with patch.object(app, 'DB', database):
                app.init_db()
                with app.db() as con:
                    con.execute("INSERT INTO devices(mac,ip,first_seen,last_seen) VALUES(?,?,?,?)",
                                ('aa:bb:cc:dd:ee:ff', '10.5.200.10', '2026-11-27', '2026-11-27'))
                self.assertEqual(app.set_device_pin('aa:bb:cc:dd:ee:ff', True)['pinned'], True)
                with app.db() as con:
                    con.execute("UPDATE devices SET ip=? WHERE mac=?", ('10.5.200.99','aa:bb:cc:dd:ee:ff'))
                    row=con.execute("SELECT ip,pinned FROM devices WHERE mac=?", ('aa:bb:cc:dd:ee:ff',)).fetchone()
                    self.assertEqual((row['ip'],row['pinned']),('10.5.200.99',1))
                app.set_device_pin('aa:bb:cc:dd:ee:ff', False)
                with app.db() as con:
                    self.assertEqual(con.execute('SELECT pinned FROM devices').fetchone()[0],0)

    def test_rejects_invalid_pin_request(self):
        with self.assertRaisesRegex(ValueError,'Invalid MAC'):
            app.set_device_pin('not-a-mac', True)
        with self.assertRaisesRegex(ValueError,'Pinned must be true or false'):
            app.set_device_pin('aa:bb:cc:dd:ee:ff', 'yes')


if __name__=='__main__':
    unittest.main()
