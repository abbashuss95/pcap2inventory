"""CSV and JSON writers."""

from __future__ import annotations

import csv
import json
from pathlib import Path


def write_json(data: dict, path: Path) -> Path:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


# Column names of each CSV, so a file with no rows still has its header line (tools that read the CSVs, such as
# the ot-asset-register-kit viewer, recognise a file by its header).
FIELDS = {
    "assets": ["id", "key", "name", "ip", "mac", "mac_vendor", "device_identity", "vlans", "suggested_role",
               "role_meaning", "confidence", "evidence", "suggested_zone", "level", "protocols_served",
               "protocols_used", "talks_to", "first_seen", "last_seen", "packets", "bytes", "notes"],
    "zones": ["id", "name", "level", "purpose", "subnets", "asset_count", "assets", "target_sl", "notes"],
    "conduits": ["id", "zone_a", "zone_b", "direction", "protocols", "conversations", "packets", "operations",
                 "cleartext_admin", "remote_access", "endpoints"],
    "findings": ["id", "severity", "title", "summary", "why", "recommendation", "iec62443", "otcc", "attack_ics",
                 "evidence", "assets"],
    "conversations": ["client", "server", "client_key", "server_key", "protocol", "category", "transport", "port",
                      "packets", "bytes", "operations", "details", "recognised_by", "first_seen", "last_seen"],
    "changes": ["change", "item", "before", "now", "why_it_matters"],
}


def _write_csv(rows: list[dict], path: Path, fields: list[str]) -> Path:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]) if rows else fields)
        w.writeheader()
        for r in rows:
            w.writerow({k: "; ".join(v) if isinstance(v, list) else v for k, v in r.items()})
    return path


def write_csvs(data: dict, outdir: Path) -> list[Path]:
    written = [_write_csv(data[name], outdir / f"{name}.csv", FIELDS[name])
               for name in ("assets", "zones", "conduits", "findings", "conversations")]
    if data.get("changes"):
        written.append(_write_csv(data["changes"]["rows"], outdir / "changes.csv", FIELDS["changes"]))
    return written
