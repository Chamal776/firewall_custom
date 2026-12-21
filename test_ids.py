import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import app


class IdsTests(unittest.TestCase):
    def test_ids_snapshot_distinguishes_running_sensor_and_no_detections(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'eve.json'
            log.write_text(json.dumps({'timestamp': '2026-11-21T12:00:00Z',
                                       'event_type': 'stats'}) + '\n')
            with mock.patch.object(app, 'EVE', log), mock.patch.object(
                    app.subprocess, 'run', return_value=mock.Mock(returncode=0)):
                snapshot = app.ids_snapshot()
            self.assertTrue(snapshot['active'])
            self.assertEqual(snapshot['alerts'], [])
            self.assertEqual(snapshot['last_event_at'], '2026-11-21T12:00:00Z')

    def test_ids_snapshot_recovers_alerts_beyond_small_live_window(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'eve.json'
            event = {'timestamp': '2026-11-21T11:00:00Z', 'event_type': 'alert',
                     'src_ip': '10.5.200.100', 'dest_ip': '10.5.0.254',
                     'alert': {'signature': 'Test detection', 'action': 'allowed'}}
            with log.open('w') as file:
                file.write(json.dumps(event) + '\n')
                file.write((json.dumps({'timestamp': '2026-11-21T12:00:00Z',
                                        'event_type': 'stats', 'padding': 'x' * 400}) +
                            '\n') * 1400)
            with mock.patch.object(app, 'EVE', log), mock.patch.object(
                    app.subprocess, 'run', return_value=mock.Mock(returncode=0)):
                snapshot = app.ids_snapshot()
            self.assertGreater(snapshot['log_bytes'], 512_000)
            self.assertEqual(snapshot['alerts'][0]['signature'], 'Test detection')


if __name__ == '__main__':
    unittest.main()
