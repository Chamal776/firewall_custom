"""Self-contained, print-ready per-device Aegira report."""
import datetime as dt
import html
import base64
from pathlib import Path

PERIODS = {"week": (7, "Last 7 Days"), "month": (30, "Last 30 Days"),
           "3months": (90, "Last 3 Months"), "6months": (180, "Last 6 Months"),
           "year": (365, "Last Year")}


def e(value):
    return html.escape(str(value if value is not None else "—"), quote=True)


def when(value):
    if not value:
        return "—"
    try:
        if isinstance(value, (int, float)):
            value = dt.datetime.fromtimestamp(value, dt.timezone.utc)
        else:
            value = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value.strftime("%d %b %Y · %H:%M UTC")
    except (ValueError, TypeError, OverflowError):
        return "—"


def size(value):
    value = max(0, int(value or 0))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1000 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{value} B"
        value /= 1000


def bars(items, key, title):
    maximum = max([int(row.get(key) or 0) for row in items] or [0])
    if not items or maximum == 0:
        return '<div class="empty">No Observations In This Period</div>'
    output = []
    for row in items:
        amount = int(row.get(key) or 0)
        percent = max(1.5, amount / maximum * 100) if amount else 0
        output.append(f'<div class="bar"><span>{e(row.get("label") or row["day"][5:])}</span>'
                      f'<div class="track"><i style="width:{percent:.1f}%"></i></div>'
                      f'<strong>{e(size(amount) if key == "bytes" else format(amount, ","))}</strong></div>')
    return f'<div class="bar-list" aria-label="{e(title)}">' + "".join(output) + "</div>"



LOCATION = "RSC - Central National Water Supply & Drainage Board"
LOGO = Path('/opt/firewallcentral/aegira-report-logo.png')

STYLE = r"""
:root{color-scheme:dark;--ink:#eaf6ff;--soft:#b9cfe0;--cyan:#68dbf2;--line:#628ca477;--panel:#122e45;--row:#17364a;--bg:#071522}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:13px/1.48 system-ui,Segoe UI,sans-serif}
.page{width:210mm;min-height:297mm;max-width:100%;margin:26px auto;display:flex;flex-direction:column;padding:19mm 16mm 16mm;background:radial-gradient(circle at 93% 6%,#1855728b,transparent 32%),linear-gradient(150deg,#102f48,#0b2032 63%,#071522);border:1px solid #598ca75c;box-shadow:0 20px 70px #0006;position:relative;overflow:hidden}
.page-main{flex:1;min-height:0}
.brand{display:flex;align-items:center;gap:12px;letter-spacing:.19em;font-weight:800;font-size:17px}
.brand .logo-image{width:47px;height:47px;display:inline-block;flex:none;background-size:contain;background-position:center;background-repeat:no-repeat;filter:drop-shadow(0 0 8px #4ad7e566)}
.cover>.brand{font-size:21px}.cover>.brand .logo-image{width:88px;height:88px}
.brand .mark{display:grid;place-items:center;width:47px;height:47px;border:2px solid var(--cyan);border-radius:13px;color:var(--cyan)}
.doc-header{display:flex;justify-content:space-between;align-items:center;padding-bottom:16px;border-bottom:1px solid var(--line);margin-bottom:25px}
.doc-header .brand{font-size:13px}.doc-header .brand .logo-image,.doc-header .mark{width:39px;height:39px}
.kicker{color:var(--cyan);letter-spacing:.15em;text-transform:uppercase;font-size:10px;font-weight:750}
h1{font-size:51px;letter-spacing:-.055em;line-height:1.06;margin:14px 0}h2{font-size:24px;letter-spacing:-.035em;margin:0 0 6px}h3{font-size:15px;margin:16px 0 10px}p{color:var(--soft);margin:7px 0 14px}
.cover{justify-content:space-between}.cover-main{margin:auto 0;position:relative;z-index:1}.cover:after{content:"";position:absolute;width:380px;height:380px;right:-155px;top:120px;border:1px solid #69d9f04d;border-radius:50%;box-shadow:0 0 0 65px #5caad207,0 0 0 132px #5caad20a;pointer-events:none}
.cover .page-main{display:flex;align-items:center}
.name{color:var(--cyan);overflow-wrap:anywhere}.subtitle{font-size:17px;max-width:570px}.cover-meta{display:flex;gap:10px;flex-wrap:wrap;margin-top:34px}.pill{background:#b6e9ff12;border:1px solid #b7e7ff38;border-radius:13px;padding:14px 16px;min-width:145px}.pill small,.metric small{display:block;color:var(--soft);letter-spacing:.08em;text-transform:uppercase;font-size:9px}.pill b{display:block;margin-top:4px;font-size:12px}
.section-head{display:flex;justify-content:space-between;align-items:baseline;gap:12px;border-bottom:1px solid var(--line);padding-bottom:11px;margin-bottom:19px}.section-head span{color:var(--soft);font-size:10px}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.field{border:1px solid #a5dfff2e;border-radius:11px;padding:12px 14px;background:#78b0cd12;min-width:0}.field span{display:block;color:var(--soft);text-transform:uppercase;letter-spacing:.09em;font-size:9px}.field strong{display:block;margin-top:3px;overflow-wrap:anywhere}
.metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:19px 0}.metric{border:1px solid #a5dfff39;background:linear-gradient(130deg,#133752,#0c2435);border-radius:12px;padding:15px}.metric b{display:block;font-size:23px;color:var(--cyan);line-height:1.2;margin:5px 0}
.bar-list{display:grid;gap:7px;margin-top:13px}.bar{display:grid;grid-template-columns:65px 1fr 75px;align-items:center;gap:10px;font-size:10px;color:var(--soft)}.bar strong{text-align:right;color:var(--ink)}.track{height:11px;background:#75c5db25;border-radius:20px;overflow:hidden}.track i{height:100%;display:block;border-radius:20px;background:linear-gradient(90deg,#256fa3,#60e1e6)}
table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:10px}th{color:var(--cyan);text-align:left;font-size:9px;letter-spacing:.08em;text-transform:uppercase}td,th{padding:8px 5px;border-bottom:1px solid #a5dfff2d;overflow-wrap:anywhere;vertical-align:top}td{color:var(--soft)}td:first-child{color:var(--ink)}.mono{font-family:ui-monospace,monospace}.chip{border:1px solid var(--line);padding:2px 5px;border-radius:6px}.domain{font-weight:650}.empty{padding:25px;color:var(--soft);border:1px dashed var(--line);border-radius:10px}.note{padding:12px 15px;background:#65e0e014;border-left:3px solid var(--cyan);border-radius:7px;margin:15px 0}.note p{margin:0}.small{font-size:10px}
.foot{display:grid;grid-template-columns:1fr auto;gap:4px 18px;align-items:end;border-top:1px solid var(--line);padding-top:9px;margin-top:17px;color:var(--soft);font-size:9px;line-height:1.35}.foot .location{color:var(--ink);font-weight:650}.foot .credit{grid-column:1}.foot .number{grid-column:2;grid-row:1/3;text-align:right;color:var(--cyan);font-weight:800;font-size:11px}
.actions{position:sticky;top:0;z-index:5;padding:10px;text-align:center;background:#091927f2;border-bottom:1px solid var(--line)}button{border:1px solid var(--cyan);border-radius:9px;background:linear-gradient(120deg,#1b789a,#114a6a);color:white;padding:10px 15px;cursor:pointer;font-weight:700}button:hover{box-shadow:0 0 20px #68dbf288}
body.light{color-scheme:light;--ink:#122c42;--soft:#3d576d;--cyan:#086e91;--line:#84a2b8;--bg:#e7f1f7}
body.light .page{background:radial-gradient(circle at 93% 6%,#b7e7ef,transparent 32%),linear-gradient(150deg,#fff,#edf7fb 63%,#e5f1f8);border-color:#adc9d8;box-shadow:0 20px 60px #24405b20}
body.light .cover:after{border-color:#328eaf6b;box-shadow:0 0 0 65px #62c3e612,0 0 0 132px #62c3e615}
body.light .pill,body.light .field{background:#ffffffc9;border-color:#9fbdd0}body.light .metric{background:linear-gradient(130deg,#fff,#e6f3f9);border-color:#a2c3d3}body.light .track{background:#b9d9e7}body.light .track i{background:linear-gradient(90deg,#0873a0,#16a5b5)}body.light td,body.light th{border-color:#aac4d5}body.light .note{background:#d5f0f2;border-color:#087e99}body.light .actions{background:#f1f8fdee}body.light button{background:linear-gradient(120deg,#0c7295,#0a5578);color:#fff}
@page{size:A4;margin:0}
@media print{html,body{margin:0;-webkit-print-color-adjust:exact;print-color-adjust:exact}.actions{display:none}.page{margin:0;width:210mm;max-width:none;height:297mm;min-height:297mm;border:0;box-shadow:none;break-after:page;page-break-after:always;-webkit-print-color-adjust:exact;print-color-adjust:exact}.page:last-child{break-after:auto}}
@media screen and (max-width:650px){.page{padding:25px;width:auto;min-height:950px;margin:8px}.grid,.metrics{grid-template-columns:1fr}.bar{grid-template-columns:50px 1fr 63px}table{font-size:9px}}
"""


def _chunks(rows, count):
    return [rows[i:i + count] for i in range(0, len(rows), count)] or [[]]


def render(data, nonce, logo_bytes=None):
    """Create fully paginated A4 HTML with an optional embedded original PNG."""
    device = data['device']
    name = device.get('name') or device.get('hostname') or device['mac']
    period = PERIODS[data['period']][1]
    days = data['dns_days']
    traffic = data['traffic']
    ips = data['ips']
    domains = data['domains']
    if logo_bytes is None:
        try:
            logo_bytes = LOGO.read_bytes()
        except OSError:
            logo_bytes = b''
    if logo_bytes and len(logo_bytes) <= 8_000_000 and logo_bytes.startswith(b'\x89PNG\r\n\x1a\n'):
        logo_url = 'data:image/png;base64,' + base64.b64encode(logo_bytes).decode('ascii')
        logo_style = '.brand .logo-image{background-image:url("' + logo_url + '")}'
        logo = '<span class="logo-image" role="img" aria-label="Aegira original logo"></span>'
    else:
        logo_style = ''
        logo = '<span class="mark">A</span>'
    brand = '<div class="brand">' + logo + '<span>AEGIRA</span></div>'
    def field(title, value):
        return f'<div class="field"><span>{e(title)}</span><strong>{e(value)}</strong></div>'
    def heading(title, code):
        return f'<div class="section-head"><h2>{e(title)}</h2><span>{e(code)}</span></div>'
    def table(headers, widths, rows, empty):
        head = ''.join(f'<th style="width:{width}%">{e(label)}</th>' for label, width in zip(headers, widths))
        body = ''.join(rows) or f'<tr><td colspan="{len(headers)}">{e(empty)}</td></tr>'
        return f'<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'
    ip_rows = [f'<tr><td><span class="chip">{e(row["family"])}</span></td><td class="mono">{e(row["address"])}</td><td>{e(when(row["first_seen"]))}</td><td>{e(when(row["last_seen"]))}</td></tr>' for row in ips]
    domain_rows = [f'<tr><td class="domain">{e(row["domain"])}</td><td>{int(row["requests"]):,}</td><td>{e(when(row["first_seen"]))}</td><td>{e(when(row["last_seen"]))}</td></tr>' for row in domains]
    blocks = []
    blocks.append(('cover', f'''<div class="cover-main"><div class="kicker">Device Intelligence / Private Report</div><h1>Network Activity<br><span class="name">{e(name)}</span></h1><p class="subtitle">A clear record of the device and the network activity Aegira observed.</p><div class="cover-meta"><div class="pill"><small>Device Identity</small><b class="mono">{e(device['mac'])}</b></div><div class="pill"><small>Domain History Range</small><b>{e(period)}</b></div><div class="pill"><small>Generated</small><b>{e(data['generated'])}</b></div></div></div>'''))
    fields = ''.join((field('Device Name', name), field('MAC Address', device['mac']), field('Device Type', data['type']), field('Manufacturer', data['manufacturer']), field('Current IPv4', device.get('ip') or 'Not observed'), field('Current IPv6', device.get('ipv6') or 'Not observed'), field('First Observed', when(device.get('first_seen'))), field('Last Observed', when(device.get('last_seen'))), field('Group', device.get('device_group') or 'Unassigned'), field('Notes', device.get('notes') or 'None')))
    metrics = f'''<div class="metrics"><div class="metric"><small>DNS Requests · {e(period)}</small><b>{sum(int(row['requests']) for row in days):,}</b></div><div class="metric"><small>Unique Domains · {e(period)}</small><b>{int(data['domain_count']):,}</b></div><div class="metric"><small>Bridge Traffic · Latest 30 UTC Days</small><b>{e(size(sum(int(row['bytes']) for row in traffic)))}</b></div></div>'''
    blocks.append(('Device Profile', heading('Device Profile', '01 / Identity') + '<div class="grid">' + fields + '</div>' + metrics + '<div class="note"><p>Traffic totals are observed bytes crossing Aegira’s bridge and include local network traffic. They may differ from ISP billing. DNS requests are not proof that a page was visited.</p></div>'))
    blocks.append(('Bridge Traffic', heading('Bridge Traffic', '02 / Latest 30 UTC Days') + '<p>Observed traffic crossing the protected bridge.</p>' + bars(traffic, 'bytes', 'Observed bridge traffic by UTC day')))
    blocks.append(('Domain Trends', heading('Domain Trends', '03 / ' + period) + '<p>Observed ordinary DNS requests, grouped by UTC period.</p>' + bars(data['dns_trend'], 'requests', 'Observed DNS requests by UTC period') + '<div class="note"><p>Long-range DNS activity is stored as daily domain summaries. Earlier activity cannot be reconstructed.</p></div>'))
    for i, chunk in enumerate(_chunks(ip_rows, 12)):
        blocks.append(('IP Address History', heading('IP Address History', f'04 / Latest 30 Days · {i + 1}') + ('<p>Addresses linked to this device’s observed MAC address.</p>' if i == 0 else '') + table(['Family', 'Address', 'First Seen', 'Last Seen'], [12, 26, 31, 31], chunk, 'No IP addresses recorded in the last 30 days.')))
    for i, chunk in enumerate(_chunks(domain_rows, 12)):
        caption = (f'<p>Domains requested via ordinary DNS; counts include background apps and are not confirmed page visits. Showing {len(domains):,} of {int(data["domain_count"]):,} domains.</p><div class="note"><p>HTTPS paths and full URLs are unavailable. Encrypted DNS, cached lookups, VPNs, and changed private MAC addresses can leave gaps.</p></div>' if i == 0 else '<p>Observed DNS domains, continued.</p>')
        blocks.append(('Observed Domain Activity', heading('Observed Domain Activity', f'05 / {period} · {i + 1}') + caption + table(['Domain', 'Requests', 'First Seen', 'Last Seen'], [34, 12, 27, 27], chunk, 'No ordinary DNS requests recorded in this period.')))
    total = len(blocks)
    pages = []
    for index, (title, content) in enumerate(blocks, 1):
        header = brand if index == 1 else f'<div class="doc-header">{brand}<span class="kicker">{e(title)}</span></div>'
        footer = f'<footer class="foot"><span class="location">{e(LOCATION)}</span><span class="credit">Developed by Chamal H. Bandara · © 2026 Aegira · Confidential</span><span class="number">Page {index} / {total}</span></footer>'
        pages.append(f'<section class="page{" cover" if index == 1 else ""}">{header}<div class="page-main{" cover-main" if index == 1 else ""}">{content}</div>{footer}</section>')
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Aegira · {e(name)} · Device Report</title><style>{STYLE}{logo_style}</style></head><body><div class="actions"><button id="theme" type="button" aria-pressed="false">Switch To Light Mode</button> <button id="print" type="button">Print / Save As PDF</button></div>{''.join(pages)}<script nonce="{e(nonce)}">const theme=document.getElementById('theme');theme.addEventListener('click',()=>{{const light=document.body.classList.toggle('light');theme.textContent=light?'Switch To Dark Mode':'Switch To Light Mode';theme.setAttribute('aria-pressed',String(light));}});document.getElementById('print').addEventListener('click',()=>window.print());</script></body></html>'''
