"""A single self-contained HTML report: opens offline in any browser, nothing is loaded from the internet."""

from __future__ import annotations

from html import escape
from pathlib import Path

from ..glossary import GLOSSARY
from .diagram import ROLE_SHORT, render_svg

SEV_COLORS = {"high": "#c62828", "medium": "#ef6c00", "low": "#616161", "info": "#0277bd"}
SEV_WORDS = {"high": "High", "medium": "Medium", "low": "Low", "info": "Info"}

CSS = """
:root{--ink:#1f2933;--muted:#5f6b7a;--line:#dfe3e8;--bg:#f6f8fa;--accent:#1f3a5f}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:var(--bg)}
header{background:var(--accent);color:#fff;padding:28px 32px}header h1{margin:0 0 4px;font-size:26px}
header p{margin:0;opacity:.85}main{max-width:1180px;margin:0 auto;padding:24px 20px 60px}
section{background:#fff;border:1px solid var(--line);border-radius:12px;padding:20px 24px;margin:0 0 20px}
h2{margin:0 0 12px;font-size:20px}h3{margin:0 0 6px;font-size:16px}
.note{background:#fff8e1;border:1px solid #ffe082;border-radius:8px;padding:10px 14px;margin:0 0 16px;font-size:14px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px}
.card{border:1px solid var(--line);border-radius:10px;padding:12px 14px}.card b{display:block;font-size:26px}
.card span{color:var(--muted);font-size:13px}
.f{border-left:5px solid;border-radius:8px;background:#fafbfc;padding:12px 16px;margin:0 0 12px}
.f .sev{font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.f p{margin:6px 0}.f .sr{font-size:13px;color:var(--muted);margin:2px 0}
nav.toc{display:flex;flex-wrap:wrap;gap:8px 16px;font-size:14px;margin:0 0 16px}nav.toc a{color:var(--accent)}
ol.read{margin:6px 0 0;padding-left:22px;font-size:14px}ol.read li{margin:3px 0}
.chg-New{color:#c62828;font-weight:600}
details summary{cursor:pointer;color:var(--accent);font-size:14px}details ul{margin:6px 0 0;padding-left:20px;font-size:13px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{background:#eef2f6;position:sticky;top:0;cursor:pointer;white-space:nowrap}tr:hover td{background:#f9fbfd}
.tw{max-height:560px;overflow:auto;border:1px solid var(--line);border-radius:8px}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff}
.c-high{background:#2e7d32}.c-medium{background:#f9a825}.c-low{background:#c62828}
input[type=search]{width:100%;max-width:360px;padding:8px 10px;border:1px solid var(--line);border-radius:8px;margin:0 0 10px;font:inherit}
.diag{overflow-x:auto;direction:ltr}.diag svg{min-width:860px}
.legend{display:flex;flex-wrap:wrap;gap:10px;font-size:12px;color:var(--muted);margin:8px 0 0}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px;vertical-align:-1px}
.muted{color:var(--muted)}dl{display:grid;grid-template-columns:minmax(0,200px) minmax(0,1fr);gap:6px 14px;margin:0}dt{font-weight:600}dd{margin:0;overflow-wrap:anywhere}@media (max-width:560px){dl{grid-template-columns:minmax(0,1fr);gap:2px}dd{margin-bottom:8px}}
.ar{direction:rtl;text-align:right;font-family:"Segoe UI",Tahoma,sans-serif}
footer{text-align:center;color:var(--muted);font-size:13px}
@page{size:A4 landscape;margin:12mm}@media print{body{background:#fff;font-size:11px;padding:0 6mm}header{background:#fff;color:#000;padding:0 0 8px}main{max-width:none;padding:0}section{border:none;border-radius:0;padding:0;margin:0 0 14px}h2{break-after:avoid}.f,.card,tr,dl,.legend{break-inside:avoid}nav.toc,input[type=search]{display:none}.tw{max-height:none;overflow:visible;border:none}table{font-size:8.5px;table-layout:auto}th,td{padding:2px 4px;white-space:normal;overflow-wrap:break-word}th{position:static}.pill{white-space:nowrap;padding:0 5px}.diag{overflow:visible}.diag svg{min-width:0;width:100%;height:auto;max-height:170mm}details>ul{display:block}a{color:inherit}}
"""

JS = """
window.addEventListener('beforeprint',function(){document.querySelectorAll('details').forEach(function(d){d.open=true;});});
document.querySelectorAll('table.sortable').forEach(function(t){
  t.querySelectorAll('th').forEach(function(th,i){th.addEventListener('click',function(){
    var rows=Array.from(t.tBodies[0].rows),asc=th.dataset.asc!=='1';th.dataset.asc=asc?'1':'0';
    rows.sort(function(a,b){var x=a.cells[i].innerText.trim(),y=b.cells[i].innerText.trim(),nx=parseFloat(x),ny=parseFloat(y);
      if(!x!==!y)return x?-1:1;
      if(!isNaN(nx)&&!isNaN(ny)&&/^[0-9.]+$/.test(x)&&/^[0-9.]+$/.test(y))return asc?nx-ny:ny-nx;
      return asc?x.localeCompare(y,undefined,{numeric:true}):y.localeCompare(x,undefined,{numeric:true});});
    rows.forEach(function(r){t.tBodies[0].appendChild(r);});});});});
var q=document.getElementById('q');if(q){q.addEventListener('input',function(){var v=q.value.toLowerCase();
  document.querySelectorAll('#assets tbody tr').forEach(function(r){r.style.display=r.innerText.toLowerCase().indexOf(v)>=0?'':'none';});});}
"""


def _table(rows: list[dict], cols: list[tuple[str, str]], table_id: str = "") -> str:
    head = "".join(f"<th>{escape(h)}</th>" for _, h in cols)
    body = []
    for r in rows:
        cells = []
        for k, _ in cols:
            v = r.get(k, "")
            if k == "confidence" and v:
                cells.append(f'<td><span class="pill c-{escape(str(v))}">{escape(str(v))}</span></td>')
            else:
                cells.append(f"<td>{escape(str(v))}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    tid = f' id="{table_id}"' if table_id else ""
    return f'<div class="tw"><table class="sortable"{tid}><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>'


def render_html(data: dict) -> str:
    cap, s = data["capture"], data["summary"]
    sev = s["findings"]
    cards = [
        (s["assets"], "devices found"),
        (s["controllers"], "controllers and field devices"),
        (s["zones"], "suggested zones"),
        (s["conduits"], "conduits between zones"),
        (sev["high"], "high findings"),
        (sev["medium"], "medium findings"),
    ]
    cards_html = "".join(f'<div class="card"><b>{n}</b><span>{escape(t)}</span></div>' for n, t in cards)

    findings = []
    for f in data["findings"]:
        color = SEV_COLORS[f["severity"]]
        ev = "".join(f"<li>{escape(e)}</li>" for e in f["evidence"])
        findings.append(
            f'<div class="f" style="border-color:{color}"><span class="sev" style="color:{color}">'
            f'{SEV_WORDS[f["severity"]]} · {escape(f["id"])}</span><h3>{escape(f["title"])}</h3>'
            f'<p>{escape(f["summary"])}</p><p><b>Why it matters:</b> {escape(f["why"])}</p>'
            f'<p><b>What to do:</b> {escape(f["recommendation"])}</p>'
            f'<p class="sr">IEC 62443-3-3: {escape("; ".join(f["iec62443"]))}</p>'
            f'<p class="sr">Related NCA OTCC controls: {escape("; ".join(f["otcc"]))}</p>'
            + (f'<p class="sr">MITRE ATT&amp;CK for ICS: {escape("; ".join(f["attack_ics"]))}</p>'
               if f["attack_ics"] else "") +
            f"<details><summary>Evidence ({len(f['evidence'])})</summary><ul>{ev}</ul></details></div>")
    findings_html = "".join(findings) or "<p>No findings. That only means nothing in this capture matched the checks.</p>"

    legend = "".join(f'<span><i style="background:{c}"></i>{escape(short)}</span>'
                     for short, c in dict(ROLE_SHORT.values()).items())

    asset_cols = [("id", "ID"), ("name", "Name"), ("ip", "IP"), ("mac", "MAC"), ("mac_vendor", "Vendor (MAC)"),
                  ("device_identity", "Identity from traffic"), ("suggested_role", "Suggested role"),
                  ("confidence", "Confidence"), ("evidence", "Why"), ("suggested_zone", "Zone"),
                  ("protocols_served", "Serves"), ("protocols_used", "Uses"), ("packets", "Packets")]
    zone_cols = [("id", "Zone"), ("name", "Name"), ("level", "Level"), ("purpose", "Purpose"),
                 ("subnets", "Subnets"), ("assets", "Members")]
    conduit_cols = [("id", "Conduit"), ("zone_a", "Zone A"), ("zone_b", "Zone B"), ("direction", "Who starts"),
                    ("protocols", "Protocols / ports"), ("operations", "Operations"),
                    ("cleartext_admin", "Clear-text admin"), ("remote_access", "Remote access"),
                    ("endpoints", "Endpoints")]
    conv_cols = [("client", "Client"), ("server", "Server"), ("protocol", "Protocol"), ("port", "Port"),
                 ("packets", "Packets"), ("operations", "Operations"), ("details", "Details"),
                 ("recognised_by", "Recognised by")]
    proto_rows = [{"protocol": p, "packets": n, "meaning": data["protocol_help"].get(p, "")}
                  for p, n in cap["protocols"].items()]
    changes_html, changes_link = "", ""
    ch = data.get("changes")
    if ch:
        counts = ", ".join(f"{n} {k.lower()}" for k, n in ch["counts"].items()) or "no changes"
        rows = [dict(r, change=r["change"]) for r in ch["rows"]]
        changes_html = (f'<section id="changes"><h2>Changes since the baseline</h2><p class="muted">Compared with '
                        f'{escape(", ".join(ch["baseline_files"]))} ({escape(ch["baseline_period"])}): '
                        f'{escape(counts)}.</p>'
                        + _table(rows, [("change", "Change"), ("item", "Device or connection"), ("before", "Before"),
                                        ("now", "Now"), ("why_it_matters", "Why it matters")]) + "</section>")
        changes_link = '<a href="#changes">Changes</a>'
    gloss = "".join(f"<tr><td><b>{escape(t)}</b></td><td>{escape(en)}</td><td class='ar'>{escape(ar)}</td></tr>"
                    for t, en, ar in GLOSSARY)

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>pcap2inventory report: {escape(", ".join(cap["files"]))}</title><style>{CSS}</style></head>
<body><header><h1>OT asset inventory and zones draft</h1>
<p>{escape(", ".join(cap["files"]))} · {escape(cap["start"])} to {escape(cap["end"])} · {cap["frames"]} packets ·
made with pcap2inventory {escape(data["tool"]["version"])}</p></header><main>
<div class="note"><b>Read this first.</b> {escape(data["disclaimer"])} The tool only saw devices that sent traffic
during the capture.</div>
<nav class="toc"><a href="#summary">Summary</a><a href="#findings">Findings</a>{changes_link}
<a href="#zones-diagram">Zones diagram</a><a href="#assets-list">Assets</a><a href="#zones">Zones</a>
<a href="#conduits">Conduits</a><a href="#protocols">Protocols</a><a href="#conversations">Conversations</a>
<a href="#glossary">Glossary</a></nav>
<section id="summary"><h2>Summary</h2><div class="cards">{cards_html}</div>
<h3 style="margin-top:16px">How to read this report</h3><ol class="read">
<li><b>Findings</b> first: the things worth checking, most serious at the top, each with what to do.</li>
<li><b>Zones diagram</b>: which devices were grouped together and which paths (conduits) cross between groups.
Red paths are the ones to look at.</li>
<li><b>Assets</b>: every device seen, with its suggested role and why. Check the low-confidence ones on site.</li>
<li><b>Conduits</b>: every path between zones with its protocols. Compare it with your firewall rules.</li>
<li>Download <b>inventory_EN.xlsx</b> (or <b>inventory_AR.xlsx</b>, with the Field Guide in Arabic) from the same folder to start an asset register and a zones worksheet.</li>
</ol></section>
<section id="findings"><h2>Findings</h2>{findings_html}</section>{changes_html}
<section id="zones-diagram"><h2>Suggested zones and conduits (IEC 62443-3-2 draft)</h2>
<p class="muted">Zones group devices by function (Purdue level) and subnet. Lines are conduits: the paths seen between
zones. Red lines skip levels, reach the internet, or carry remote access or clear-text admin. Hover a box for details
(on a phone, swipe sideways to see the whole diagram).</p>
<div class="diag">{render_svg(data)}</div><div class="legend">{legend}</div></section>
<section id="assets-list"><h2>Assets</h2><input type="search" id="q" placeholder="Filter: type an IP, vendor, role or protocol">
{_table(data["assets"], asset_cols, "assets")}</section>
<section id="zones"><h2>Zones</h2>{_table(data["zones"], zone_cols)}</section>
<section id="conduits"><h2>Conduits</h2>{_table(data["conduits"], conduit_cols)}</section>
<section id="protocols"><h2>Protocols seen</h2>{_table(proto_rows, [("protocol", "Protocol"), ("packets", "Packets"),
                                                      ("meaning", "What it is")])}</section>
<section id="conversations"><h2>All conversations</h2>{_table(data["conversations"], conv_cols)}</section>
<section id="glossary"><h2>Words used in this report</h2><div class="tw"><table><thead><tr><th>Term</th><th>Meaning</th>
<th class="ar">المعنى</th></tr></thead><tbody>{gloss}</tbody></table></div></section>
<section><h2>About this analysis</h2><dl>
<dt>Method</dt><dd>Passive: the capture file was read; nothing was sent to any network.</dd>
<dt>Packets read</dt><dd>{cap["frames"]} ({cap["recognised"]} matched a known protocol)</dd>
<dt>Capture length</dt><dd>{cap["duration_seconds"]} seconds</dd>
<dt>Vendor names</dt><dd>From the IEEE OUI registry (MAC address prefix). Devices behind a router show the router's
MAC, so their vendor is unknown.</dd>
<dt>Limits</dt><dd>Quiet devices are missed. Encrypted traffic shows who talks, not what is said. Roles come from
behaviour and can be wrong, for example when one computer is both an HMI and an engineering workstation.</dd>
</dl></section>
<footer>pcap2inventory · open-source · passive OT asset discovery</footer></main><script>{JS}</script></body></html>
"""


def write_html(data: dict, path: Path) -> Path:
    path.write_text(render_html(data), encoding="utf-8")
    return path
