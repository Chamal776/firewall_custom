#!/usr/bin/env python3
"""Read-only audit of per-device stored bytes; run with sudo on the firewall."""
import sqlite3
import sys
from pathlib import Path

db = Path('/var/lib/firewallcentral/traffic.sqlite3')
if not db.is_file():
    raise SystemExit(f'Usage database not found: {db}')
search = (sys.argv[1] if len(sys.argv) > 1 else 'redmi').lower()
con = sqlite3.connect(f'file:{db}?mode=ro', uri=True)
con.row_factory = sqlite3.Row
rows = con.execute('''SELECT mac, name, hostname, ip, first_seen, last_seen, rx, tx
    FROM devices WHERE lower(coalesce(name,'') || ' ' || coalesce(hostname,'') || ' ' || mac)
    LIKE ? ORDER BY last_seen DESC''', ('%' + search + '%',)).fetchall()
if not rows:
    print(f'No matching device for {search!r}. Try part of the phone name or its MAC.')
for row in rows:
    print(f"\nDevice: {row['name'] or row['hostname'] or row['mac']} / {row['mac']}")
    print(f"IP: {row['ip'] or '-'}  first seen: {row['first_seen']}  last seen: {row['last_seen']}")
    print(f"Stored lifetime: down={row['rx']:,} B  up={row['tx']:,} B  combined={row['rx']+row['tx']:,} B")
    totals = con.execute('SELECT coalesce(sum(rx),0),coalesce(sum(tx),0) FROM daily WHERE mac=?',
                         (row['mac'],)).fetchone()
    print(f'Daily-record sum: down={totals[0]:,} B  up={totals[1]:,} B')
    for day in con.execute('SELECT day,rx,tx FROM daily WHERE mac=? ORDER BY day DESC LIMIT 10',
                           (row['mac'],)):
        print(f"  {day['day']} UTC: down={day['rx']:,} B  up={day['tx']:,} B  combined={day['rx']+day['tx']:,} B")
