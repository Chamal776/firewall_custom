import datetime as dt
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import powerctl


class PowerTests(unittest.TestCase):
    def test_rejects_missing_zone_and_past_or_distant_time(self):
        now = dt.datetime(2026, 11, 20, 12, 0, tzinfo=powerctl.UTC)
        for value in ('2026-11-20T13:00:00', '2026-11-20T11:00:00Z',
                      '2027-02-20T13:00:00Z', 'invalid'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                powerctl.parse_time(value, now)
        self.assertEqual(powerctl.parse_time('2026-11-20T13:00:00+01:00',
                                             now - dt.timedelta(hours=1)).hour, 12)

    def test_one_time_shutdown_timer_persists_and_is_not_caught_up(self):
        with tempfile.TemporaryDirectory() as temp:
            with mock.patch.multiple(powerctl, STATE=Path(temp) / 'power.json',
                                     TIMER=Path(temp) / 'off.timer',
                                     SERVICE=Path(temp) / 'off.service'):
                with mock.patch.object(powerctl, 'run') as run:
                    when = (dt.datetime.now(powerctl.UTC) + dt.timedelta(hours=3)).isoformat()
                    result = powerctl.change('schedule-off', when)
                    self.assertEqual(result['off'], powerctl.parse_time(when).isoformat())
                    self.assertIn('Persistent=false', powerctl.TIMER.read_text())
                    self.assertIn('OnCalendar=', powerctl.TIMER.read_text())
                    self.assertIn('ExecStart=/usr/bin/systemctl poweroff', powerctl.SERVICE.read_text())
                    run.assert_any_call('systemctl', 'enable', '--now', 'firewallcentral-poweroff.timer')
                    powerctl.change('cancel-off')
                    self.assertIsNone(powerctl.read()['off'])
                    run.assert_any_call('systemctl', 'disable', '--now', 'firewallcentral-poweroff.timer')

    def test_rtc_does_not_replace_another_alarm(self):
        with tempfile.TemporaryDirectory() as temp:
            alarm = Path(temp) / 'wakealarm'
            alarm.write_text('2200000000\n')
            with mock.patch.multiple(powerctl, STATE=Path(temp) / 'power.json', RTC_ALARM=alarm):
                with mock.patch.object(powerctl, 'run') as run:
                    future = (dt.datetime.now(powerctl.UTC) + dt.timedelta(hours=2)).isoformat()
                    with self.assertRaisesRegex(ValueError, 'Another RTC alarm'):
                        powerctl.change('schedule-on', future)
                    run.assert_not_called()

    def test_immediate_action_has_delay(self):
        with mock.patch.object(powerctl, 'run') as run:
            powerctl.immediate('reboot')
            self.assertIn('--on-active=3s', run.call_args.args)
            self.assertEqual(run.call_args.args[-1], 'reboot')
            with self.assertRaises(ValueError):
                powerctl.immediate('halt')

    def test_daily_schedule_arms_wake_before_shutdown_and_cancels(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            alarm = base / 'wakealarm'
            alarm.write_text('0\n')
            with mock.patch.multiple(powerctl, STATE=base / 'state.json',
                                     RTC_ALARM=alarm,
                                     DAILY_TIMER=base / 'daily.timer',
                                     DAILY_SERVICE=base / 'daily.service'):
                with mock.patch.object(powerctl, 'run') as run:
                    now = dt.datetime.now(powerctl.UTC)
                    off = (now + dt.timedelta(hours=2)).strftime('%H:%M')
                    on = (now + dt.timedelta(hours=4)).strftime('%H:%M')
                    result = powerctl.daily_change('schedule-daily', off, on, 'UTC')
                    self.assertEqual(result['daily']['off'], off)
                    self.assertIn('Persistent=false', powerctl.DAILY_TIMER.read_text())
                    self.assertIn('daily-off', powerctl.DAILY_SERVICE.read_text())
                    self.assertIsNotNone(result['daily_next_on'])
                    powerctl.execute_daily_off()
                    calls = run.call_args_list
                    self.assertEqual(calls[-2].args[:3], ('rtcwake', '-m', 'no'))
                    self.assertEqual(calls[-1].args, ('systemctl', 'poweroff'))
                    self.assertIsNotNone(powerctl.read()['daily_alarm'])
                    alarm.write_text(str(powerctl.read()['daily_alarm']))
                    powerctl.daily_change('cancel-daily')
                    self.assertIsNone(powerctl.read()['daily'])
                    self.assertIn(mock.call('rtcwake', '-m', 'disable'), run.call_args_list)

    def test_daily_schedule_requires_rtc_and_excludes_one_time(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            with mock.patch.multiple(powerctl, STATE=base / 'state.json',
                                     RTC_ALARM=base / 'missing'):
                with self.assertRaisesRegex(ValueError, 'RTC wake'):
                    powerctl.daily_change('schedule-daily', '22:00', '06:00', 'UTC')
                (base / 'missing').write_text('0\n')
                powerctl.save({'off': (dt.datetime.now(powerctl.UTC) +
                                      dt.timedelta(hours=3)).isoformat(), 'on': None})
                with self.assertRaisesRegex(ValueError, 'one-time'):
                    powerctl.daily_change('schedule-daily', '22:00', '06:00', 'UTC')

    def test_failed_daily_timer_does_not_leave_new_units_or_schedule(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            alarm = base / 'wakealarm'
            alarm.write_text('0\n')
            with mock.patch.multiple(powerctl, STATE=base / 'state.json',
                                     RTC_ALARM=alarm,
                                     DAILY_TIMER=base / 'daily.timer',
                                     DAILY_SERVICE=base / 'daily.service'):
                def fail_restart(*args):
                    if args[:2] == ('systemctl', 'restart'):
                        raise RuntimeError('timer rejected')
                now = dt.datetime.now(powerctl.UTC)
                off = (now + dt.timedelta(hours=2)).strftime('%H:%M')
                on = (now + dt.timedelta(hours=4)).strftime('%H:%M')
                with mock.patch.object(powerctl, 'run', side_effect=fail_restart), mock.patch.object(
                        powerctl.subprocess, 'run') as subprocess_run:
                    with self.assertRaisesRegex(RuntimeError, 'timer rejected'):
                        powerctl.daily_change('schedule-daily', off, on, 'UTC')
                    self.assertFalse(powerctl.DAILY_TIMER.exists())
                    self.assertFalse(powerctl.DAILY_SERVICE.exists())
                    self.assertIsNone(powerctl.read()['daily'])
                    self.assertTrue(any('disable' in call.args[0] for call in
                                        subprocess_run.call_args_list))


if __name__ == '__main__':
    unittest.main()
