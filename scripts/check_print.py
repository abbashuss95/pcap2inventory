"""Check that a printed report (PDF) keeps all text on the page.

Used in CI after printing examples/demo-water-plant/report.html with headless Chrome:

    python scripts/check_print.py report.pdf examples/demo-water-plant/inventory.json

It fails when
  * any word sits closer than 5 mm to the left or right edge of a page (text that a printer would cut), or
  * a value that must be printed is missing, which happens when a wide table or the diagram is cut off at
    the right edge instead of being fitted to the page: every table header, device id and IP address.

Needs pdftotext from poppler-utils.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

EDGE_PT = 5 / 25.4 * 72  # 5 mm in points


def words(pdf: str) -> tuple[list[tuple[int, float, float, float, str]], int]:
    xml = subprocess.run(["pdftotext", "-bbox", pdf, "-"], capture_output=True, text=True, check=True).stdout
    out, page, width = [], 0, 0.0
    for line in xml.splitlines():
        m = re.search(r'<page width="([\d.]+)" height="([\d.]+)"', line)
        if m:
            page += 1
            width = float(m.group(1))
            continue
        m = re.search(r'<word xMin="([\d.]+)" yMin="[\d.]+" xMax="([\d.]+)" yMax="[\d.]+">(.*)</word>', line)
        if m:
            out.append((page, float(m.group(1)), float(m.group(2)), width, m.group(3)))
    return out, page


def main(pdf: str, inventory: str) -> int:
    found, pages = words(pdf)
    problems = [f"page {p}: '{w}' is {min(x0, width - x1) / 72 * 25.4:.1f} mm from the edge"
                for p, x0, x1, width, w in found if x0 < EDGE_PT or x1 > width - EDGE_PT]
    text = " ".join(w for *_, w in found).replace("&amp;", "&")
    data = json.loads(Path(inventory).read_text(encoding="utf-8"))
    must = set()
    for a in data["assets"]:
        must.add(a["id"])
        if a.get("ip"):
            must.add(a["ip"])
    for header in ("Packets", "Recognised", "Confidence", "Serves", "Uses", "Members", "Endpoints"):
        must.add(header)
    for z in data["zones"]:
        must.add(z["id"])
    missing = sorted(m for m in must if m not in text)
    problems += [f"'{m}' is missing from the printed report (cut off?)" for m in missing]
    print(f"{pdf}: {pages} pages, {len(found)} words checked")
    for p in problems[:30]:
        print("  PROBLEM:", p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
