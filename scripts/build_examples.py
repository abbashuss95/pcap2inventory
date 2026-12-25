"""Regenerate the example outputs committed in examples/ and the README picture.

    python scripts/build_examples.py

CI runs this and fails if the committed examples are out of date
(the Excel file and PNG are skipped in that check because they embed timestamps or need extra tools).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pcap2inventory.analyzer import analyze  # noqa: E402
from pcap2inventory.report import inventory_to_dict, write_all  # noqa: E402
from pcap2inventory.report.diagram import render_svg  # noqa: E402


def main() -> int:
    sample = ROOT / "samples" / "demo-water-plant.pcap"
    out = ROOT / "examples" / "demo-water-plant"
    inv = analyze(sample)
    written = write_all(inv, out)
    for p in written:
        print(f"wrote {p.relative_to(ROOT)}")

    # the same plant a week later, compared with the first capture
    from pcap2inventory.compare import load_baseline

    week2 = analyze(ROOT / "samples" / "demo-water-plant-week2.pcap")
    for p in write_all(week2, ROOT / "examples" / "demo-week2-changes", baseline=load_baseline(out)):
        print(f"wrote {p.relative_to(ROOT)}")
    svg = render_svg(inventory_to_dict(inv)).replace('width="100%"', 'width="1120"')
    images = ROOT / "docs" / "images"
    images.mkdir(parents=True, exist_ok=True)
    (images / "zones-diagram.svg").write_text(svg, encoding="utf-8")
    print("wrote docs/images/zones-diagram.svg")
    try:
        import cairosvg
    except ImportError:
        print("cairosvg not installed: skipped docs/images/zones-diagram.png")
    else:
        cairosvg.svg2png(bytestring=svg.encode(), write_to=str(images / "zones-diagram.png"), output_width=1680,
                         background_color="white")
        print("wrote docs/images/zones-diagram.png")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
