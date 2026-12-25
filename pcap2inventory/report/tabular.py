"""CSV and JSON writers."""

from __future__ import annotations

import csv
import json
from pathlib import Path


def write_json(data: dict, path: Path) -> Path:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def _write_csv(rows: list[dict], path: Path) -> Path:
    with path.open("w", newline="", encoding="utf-8") as fh:
        if not rows:
            return path
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        for r in rows:
            w.writerow({k: "; ".join(v) if isinstance(v, list) else v for k, v in r.items()})
    return path


def write_csvs(data: dict, outdir: Path) -> list[Path]:
    written = [_write_csv(data[name], outdir / f"{name}.csv") for name in ("assets", "zones", "conduits", "findings",
                                                                            "conversations")]
    if data.get("changes"):
        written.append(_write_csv(data["changes"]["rows"], outdir / "changes.csv"))
    return written
