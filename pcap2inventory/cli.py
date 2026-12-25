"""Command line: `pcap2inventory capture.pcap` or `pcap2inventory demo`."""

from __future__ import annotations

import argparse
import sys
import webbrowser
from importlib import resources
from pathlib import Path

from . import __version__
from .analyzer import analyze
from .pcapread import CaptureError
from .report.write import FORMATS, write_all

SEV_MARK = {"high": "HIGH  ", "medium": "MEDIUM", "low": "LOW   ", "info": "INFO  "}


def demo_capture() -> Path:
    """Path to the bundled demo capture (a fictional water treatment plant)."""
    return Path(str(resources.files("pcap2inventory").joinpath("data/demo-water-plant.pcap")))


def _print_summary(inv, written: list[Path], out: Path) -> None:
    s = inv.stats
    assets = inv.asset_list()
    print(f"\nRead {s.frames} packets from {', '.join(s.files)} ({s.duration:.0f} s of traffic)\n")
    print(f"{'ID':5} {'Name / IP':30} {'Suggested role':45} {'Conf.':7} Zone")
    print("-" * 104)
    zn = {z.id: z.name for z in inv.zones}
    for a in assets:
        label = a.label if not a.ip or a.label == a.ip else f"{a.label} ({a.ip})"
        zone = f"{a.zone} {zn.get(a.zone, '')}" if a.zone else "-"
        print(f"{a.id:5} {label[:30]:30} {a.role:45} {a.confidence:7} {zone}")
    print(f"\n{len(inv.zones)} suggested zones, {len(inv.conduits)} conduits")
    if inv.findings:
        print("\nFindings:")
        for f in inv.findings:
            print(f"  {SEV_MARK[f.severity]} {f.id}  {f.title}")
    print(f"\nWrote {len(written)} files to {out}/")
    for p in written:
        print(f"  {p.name}")
    report = out / "report.html"
    if report.exists():
        print(f"\nOpen {report} in your browser to see the full report.")


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(
        prog="pcap2inventory",
        description="Turn a capture from an OT network into an asset inventory and a draft IEC 62443 "
                    "zones-and-conduits model. Passive: it only reads the file.",
        epilog="Examples:\n  pcap2inventory demo\n  pcap2inventory site.pcapng -o site-report\n"
               "  pcap2inventory a.pcap b.pcap --format html,xlsx",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("captures", nargs="+", metavar="CAPTURE",
                        help="pcap / pcapng file(s), optionally .gz; or the word 'demo' for the bundled sample")
    parser.add_argument("-o", "--out", default=None, help="output folder (default: <capture name>-report)")
    parser.add_argument("--format", default=",".join(FORMATS),
                        help=f"comma-separated outputs from {', '.join(FORMATS)} (default: all)")
    parser.add_argument("--baseline", metavar="REPORT",
                        help="an earlier report folder or inventory.json: also list new devices, devices not seen any "
                             "more and new connections")
    parser.add_argument("--open", action="store_true", help="open the HTML report in your browser when done")
    parser.add_argument("-q", "--quiet", action="store_true", help="only print the output folder")
    parser.add_argument("--version", action="version", version=f"pcap2inventory {__version__}")
    args = parser.parse_args(argv)

    paths: list[Path] = []
    for c in args.captures:
        paths.append(demo_capture() if c == "demo" else Path(c))
    for p in paths:
        if not p.exists():
            parser.error(f"file not found: {p}")
    formats = tuple(f.strip() for f in args.format.split(",") if f.strip())
    bad = [f for f in formats if f not in FORMATS]
    if bad:
        parser.error(f"unknown format(s): {', '.join(bad)}")
    out = Path(args.out) if args.out else Path(f"{paths[0].name.split('.')[0]}-report")

    baseline = None
    if args.baseline:
        from .compare import load_baseline

        try:
            baseline = load_baseline(args.baseline)
        except (OSError, ValueError) as e:
            parser.error(f"cannot use baseline: {e}")

    def progress(frames: int) -> None:
        print(f"  ... {frames:,} packets read", file=sys.stderr, flush=True)

    try:
        inv = analyze(paths, progress=None if args.quiet else progress)
    except CaptureError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    written = write_all(inv, out, formats, baseline=baseline)
    if args.quiet:
        print(out)
    else:
        _print_summary(inv, written, out)
        if baseline is not None:
            from .compare import compare
            from .report import inventory_to_dict

            counts = compare(baseline, inventory_to_dict(inv))["counts"]
            text = ", ".join(f"{n} {k.lower()}" for k, n in counts.items()) or "nothing changed"
            print(f"Compared with the baseline: {text} (see the Changes section of the report).")
    if args.open and (out / "report.html").exists():
        webbrowser.open((out / "report.html").resolve().as_uri())
    return 0
