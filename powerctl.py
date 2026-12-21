"""One-time appliance power controls; invoked only by the authenticated dashboard."""
import datetime as dt
import json
import os
import re
from pathlib import Path
import secrets
import subprocess
import threading
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

STATE = Path('/etc/firewallcentral/power.json')
TIMER = Path('/etc/systemd/system/firewallcentral-poweroff.timer')
SERVICE = Path('/etc/systemd/system/firewallcentral-poweroff.service')
RTC_ALARM = Path('/sys/class/rtc/rtc0/wakealarm')
DAILY_TIMER = Path('/etc/systemd/system/firewallcentral-daily-off.timer')
DAILY_SERVICE = Path('/etc/systemd/system/firewallcentral-daily-off.service')
LOCK = threading.RLock()
UTC = dt.timezone.utc

def load_zone(name):
    # UTC needs no external tzdata package on Windows development machines.
    return UTC if name == 'UTC' else ZoneInfo(name)


def parse_time(value, now=None):
    """Accept an aware ISO timestamp 2 minutes to 30 days in the future."""
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError('Supply a date and time with a time zone')
    try:
        when = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as exc:
        raise ValueError('Invalid date and time') from exc
    if when.tzinfo is None or when.utcoffset() is None:
        raise ValueError('A time zone is required')
    when = when.astimezone(UTC).replace(microsecond=0)
    now = now or dt.datetime.now(UTC)
    if not dt.timedelta(minutes=2) <= when - now <= dt.timedelta(days=30):
        raise ValueError('Choose a time between 2 minutes and 30 days from now')
    return when


def run(*args):
    subprocess.run(args, check=True, capture_output=True, text=True, timeout=15)


def read():
    try:
        data = json.loads(STATE.read_text())
        return {key: data.get(key) for key in ('off', 'on', 'daily', 'daily_alarm')}
    except (FileNotFoundError, ValueError, OSError, TypeError):
        return {'off': None, 'on': None, 'daily': None, 'daily_alarm': None}


def save(data):
    STATE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = STATE.with_suffix('.tmp')
    temp.write_text(json.dumps(data))
    temp.chmod(0o600)
    os.replace(temp, STATE)


def status():
    with LOCK:
        data = read()
        now = dt.datetime.now(UTC)
        for key in ('off', 'on'):
            try:
                if data[key] and dt.datetime.fromisoformat(data[key]) <= now:
                    data[key] = None
            except (TypeError, ValueError):
                data[key] = None
        available = RTC_ALARM.exists() and os.access(RTC_ALARM, os.W_OK)
        daily = data.get('daily')
        next_off = next_on = None
        if daily:
            try:
                zone = load_zone(daily['timezone'])
                next_off = next_daily(daily['off'], zone, now)
                next_on = next_daily(daily['on'], zone, next_off + dt.timedelta(seconds=1))
            except (KeyError, ValueError, ZoneInfoNotFoundError):
                daily = None
        return {'off': data['off'], 'on': data['on'], 'daily': daily,
                'daily_next_off': next_off.isoformat() if next_off else None,
                'daily_next_on': next_on.isoformat() if next_on else None,
                'rtc_available': available,
                'time': now.isoformat(), 'timezone': str(dt.datetime.now().astimezone().tzinfo)}

def next_daily(clock, zone, after):
    hour, minute = map(int, clock.split(':'))
    local = after.astimezone(zone)
    for add_days in range(3):
        day = local.date() + dt.timedelta(days=add_days)
        candidate = dt.datetime(day.year, day.month, day.day, hour, minute,
                                tzinfo=zone).astimezone(UTC)
        # Skip a non-existent local time during a DST transition.
        if candidate.astimezone(zone).strftime('%H:%M') != clock:
            continue
        if candidate > after:
            return candidate
    raise ValueError('No valid next daily time')

def daily_change(action, off=None, on=None, timezone=None):
    with LOCK:
        data = read()
        if action == 'cancel-daily':
            run('systemctl', 'disable', '--now', DAILY_TIMER.name)
            alarm = data.get('daily_alarm')
            if alarm and RTC_ALARM.exists() and RTC_ALARM.read_text().strip() == str(alarm):
                run('rtcwake', '-m', 'disable')
            data['daily'] = data['daily_alarm'] = None
            save(data)
            return status()
        if action != 'schedule-daily':
            raise ValueError('Unknown daily action')
        if data['off'] or data['on']:
            raise ValueError('Cancel the one-time power schedule before enabling daily power')
        owned_alarm = data.get('daily_alarm')
        if (owned_alarm and RTC_ALARM.exists() and
                RTC_ALARM.read_text().strip() == str(owned_alarm)):
            raise ValueError('Disable the current daily timer before changing an armed wake alarm')
        if not RTC_ALARM.exists() or not os.access(RTC_ALARM, os.W_OK):
            raise ValueError('Daily on/off requires a writable RTC wake alarm')
        if not all(isinstance(value, str) for value in (off, on, timezone)):
            raise ValueError('Supply off time, on time, and time zone')
        for clock in (off, on):
            if not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d', clock):
                raise ValueError('Use a 24-hour time such as 22:30')
        if off == on:
            raise ValueError('Daily on and off times must differ')
        try:
            zone = load_zone(timezone)
        except (ZoneInfoNotFoundError, ValueError, KeyError) as exc:
            raise ValueError('Use a valid IANA time zone') from exc
        now = dt.datetime.now(UTC)
        next_off = next_daily(off, zone, now)
        if next_off - now < dt.timedelta(minutes=2):
            raise ValueError('Choose an off time at least two minutes from now')
        next_on = next_daily(on, zone, next_off + dt.timedelta(seconds=1))
        if next_on - next_off > dt.timedelta(hours=23, minutes=58):
            raise ValueError('Daily wake must follow shutdown within 24 hours')
        service = ('[Unit]\nDescription=Aegira daily power-off with RTC wake\n'
                   '[Service]\nType=oneshot\n'
                   'ExecStart=/usr/bin/python3 /opt/firewallcentral/powerctl.py daily-off\n')
        timer = ('[Unit]\nDescription=Aegira daily power-off timer\n'
                 '[Timer]\nOnCalendar=*-*-* ' + off + ':00 ' + timezone + '\n'
                 'AccuracySec=1s\nPersistent=false\n'
                 'Unit=' + DAILY_SERVICE.name + '\n'
                 '[Install]\nWantedBy=timers.target\n')
        previous_service = DAILY_SERVICE.read_text() if DAILY_SERVICE.exists() else None
        previous_timer = DAILY_TIMER.read_text() if DAILY_TIMER.exists() else None
        try:
            DAILY_SERVICE.write_text(service)
            DAILY_TIMER.write_text(timer)
            run('systemctl', 'daemon-reload')
            run('systemctl', 'enable', '--now', DAILY_TIMER.name)
            run('systemctl', 'restart', DAILY_TIMER.name)
        except Exception:
            for path, previous in ((DAILY_SERVICE, previous_service), (DAILY_TIMER, previous_timer)):
                if previous is None:
                    path.unlink(missing_ok=True)
                else:
                    path.write_text(previous)
            run('systemctl', 'daemon-reload')
            if previous_timer is not None and data.get('daily'):
                run('systemctl', 'restart', DAILY_TIMER.name)
            else:
                # A failed new timer must not remain enabled after its file is removed.
                subprocess.run(('systemctl', 'disable', '--now', DAILY_TIMER.name),
                               capture_output=True, check=False, timeout=15)
            raise
        data['daily'] = {'off': off, 'on': on, 'timezone': timezone}
        data['daily_alarm'] = None
        save(data)
        return status()

def execute_daily_off():
    with LOCK:
        data = read()
        daily = data.get('daily')
        if not daily:
            return
        now = dt.datetime.now(UTC)
        zone = load_zone(daily['timezone'])
        wake = next_daily(daily['on'], zone, now)
        # The timer can be delayed; never arm a wake far beyond the intended window.
        if wake - now > dt.timedelta(hours=24):
            raise ValueError('Next daily wake is too far away')
        alarm = RTC_ALARM.read_text().strip()
        if alarm not in ('', '0', str(data.get('daily_alarm'))):
            raise ValueError('Another RTC wake alarm is already set')
        run('rtcwake', '-m', 'no', '-t', str(int(wake.timestamp())))
        data['daily_alarm'] = int(wake.timestamp())
        save(data)
        run('systemctl', 'poweroff')


def change(action, value=None):
    with LOCK:
        data = read()
        if data.get('daily'):
            raise ValueError('Cancel the daily schedule before changing a one-time schedule')
        if action == 'schedule-off':
            when = parse_time(value)
            if data['on'] and when >= dt.datetime.fromisoformat(data['on']):
                raise ValueError('Power-off must precede the scheduled power-on')
            SERVICE.write_text('[Unit]\nDescription=FirewallCentral scheduled power-off\n'
                               '[Service]\nType=oneshot\nExecStart=/usr/bin/systemctl poweroff\n')
            TIMER.write_text('[Unit]\nDescription=FirewallCentral one-time power-off\n'
                             '[Timer]\nOnCalendar=' + when.strftime('%Y-%m-%d %H:%M:%S UTC') +
                             '\nAccuracySec=1s\nPersistent=false\n'
                             'Unit=firewallcentral-poweroff.service\n'
                             '[Install]\nWantedBy=timers.target\n')
            run('systemctl', 'daemon-reload')
            run('systemctl', 'enable', '--now', 'firewallcentral-poweroff.timer')
            run('systemctl', 'restart', 'firewallcentral-poweroff.timer')
            data['off'] = when.isoformat()
        elif action == 'cancel-off':
            run('systemctl', 'disable', '--now', 'firewallcentral-poweroff.timer')
            data['off'] = None
        elif action == 'schedule-on':
            when = parse_time(value)
            if data['off'] and dt.datetime.fromisoformat(data['off']) >= when:
                raise ValueError('Power-on must follow scheduled power-off')
            if not RTC_ALARM.exists() or not os.access(RTC_ALARM, os.W_OK):
                raise ValueError('This server has no writable RTC wake alarm')
            old_alarm = RTC_ALARM.read_text().strip()
            previous = (str(int(dt.datetime.fromisoformat(data['on']).timestamp()))
                        if data['on'] else None)
            if old_alarm not in ('', '0', previous):
                raise ValueError('Another RTC alarm is already set; it was not replaced')
            run('rtcwake', '-m', 'no', '-t', str(int(when.timestamp())))
            data['on'] = when.isoformat()
        elif action == 'cancel-on':
            if data['on']:
                run('rtcwake', '-m', 'disable')
            data['on'] = None
        else:
            raise ValueError('Unknown power action')
        save(data)
        return status()


def immediate(action):
    if action not in ('reboot', 'poweroff'):
        raise ValueError('Unknown power action')
    unit = 'firewallcentral-' + secrets.token_hex(5)
    run('systemd-run', '--collect', '--unit=' + unit, '--on-active=3s',
        '/usr/bin/systemctl', action)
    return {'ok': True, 'message': action + ' requested; the connection will close shortly'}


if __name__ == '__main__':
    import sys
    if sys.argv[1:] != ['daily-off']:
        raise SystemExit('Unsupported power operation')
    execute_daily_off()
