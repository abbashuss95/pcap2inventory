"""Write every output format into one folder."""

from __future__ import annotations

from pathlib import Path

from ..analyzer import Inventory
from .html import write_html
from .markdown import write_markdown
from .model import inventory_to_dict
from .tabular import write_csvs, write_json

FORMATS = ("html", "xlsx", "csv", "json", "md")


def write_all(inv: Inventory, outdir: str | Path, formats: tuple[str, ...] = FORMATS,
              baseline: dict | None = None) -> list[Path]:
    """Write the chosen formats. `baseline` is an earlier inventory.json (see compare.load_baseline)."""
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    data = inventory_to_dict(inv)
    if baseline is not None:
        from ..compare import compare

        data["changes"] = compare(baseline, data)
    written: list[Path] = []
    if "html" in formats:
        written.append(write_html(data, out / "report.html"))
    if "xlsx" in formats:
        try:
            from .excel import write_excel
        except ImportError:  # pragma: no cover - openpyxl is a normal dependency
            pass
        else:
            written.append(write_excel(data, out / "inventory.xlsx"))
    if "csv" in formats:
        written += write_csvs(data, out)
    if "json" in formats:
        written.append(write_json(data, out / "inventory.json"))
    if "md" in formats:
        written.append(write_markdown(data, out / "report.md"))
    return written
