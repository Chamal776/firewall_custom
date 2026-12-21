import json
import pathlib
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import app


class LogsTests(unittest.TestCase):
    def test_combines_retained_audit_and_ids_alerts_in_time_order(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            database = root / 'traffic.sqlite3'
            eve = root / 'eve.json'
            with sqlite3.connect(database) as connection:
                connection.execute('CREATE TABLE events(id INTEGER PRIMARY KEY, at TEXT, kind TEXT, detail TEXT)')
                connection.execute("INSERT INTO events VALUES(1,'2026-11-27T03:00:00+00:00','new device','Phone connected')")
            connection.close()
            eve.write_text('\n'.join((
                json.dumps({'event_type': 'dns', 'timestamp': '2026-11-27T03:05:00+00:00'}),
                json.dumps({'event_type': 'alert', 'timestamp': '2026-11-27T03:10:00+00:00',
                            'src_ip': '10.5.0.2', 'dest_ip': '10.5.0.3',
                            'alert': {'signature': 'Synthetic Test Alert', 'action': 'allowed'}}),
            )) + '\n')
            with patch.object(app, 'DB', database), patch.object(app, 'EVE', eve):
                result = app.logs_snapshot()
            self.assertEqual(result['audit_count'], 1)
            self.assertEqual(result['ids_count'], 1)
            self.assertEqual([entry['source'] for entry in result['entries']], ['IDS', 'Audit'])
            self.assertIn('Synthetic Test Alert', result['entries'][0]['detail'])
            self.assertNotIn('dns', str(result['entries']))

    def test_csv_cells_do_not_execute_as_formulas(self):
        self.assertEqual(app.safe_csv_cell('=SUM(1,1)'), "'=SUM(1,1)")
        self.assertEqual(app.safe_csv_cell(' @evil'), "' @evil")
        self.assertEqual(app.safe_csv_cell('Normal event'), 'Normal event')


if __name__ == '__main__':
    unittest.main()
