"""Compare a new analysis with an earlier one (its inventory.json): what is new, what is gone, what changed.

Useful when the same site is captured again, for example before and after a project or every quarter.
"""

from __future__ import annotations

import json
from pathlib import Path


def load_baseline(path: str | Path) -> dict:
    p = Path(path)
    if p.is_dir():
        p = p / "inventory.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    if "assets" not in data or "conversations" not in data:
        raise ValueError(f"{p} is not an inventory.json written by pcap2inventory")
    data["_path"] = str(p)
    return data


def _asset_key(row: dict) -> str:
    return row.get("key") or row.get("ip") or f"mac:{row.get('mac', '')}"


def _label(row: dict) -> str:
    name, ip = row.get("name") or "", row.get("ip") or row.get("mac") or ""
    return f"{name} ({ip})" if name and ip else (name or ip)


def _conv_key(row: dict) -> tuple:
    return (row.get("client_key") or row["client"], row.get("server_key") or row["server"], row["protocol"],
            str(row.get("port", "")))


def compare(old: dict, new: dict) -> dict:
    """Return the differences as rows a person can read, plus counts."""
    old_assets = {_asset_key(a): a for a in old["assets"]}
    new_assets = {_asset_key(a): a for a in new["assets"]}
    rows: list[dict] = []
    for k, a in new_assets.items():
        if k not in old_assets:
            rows.append({"change": "New device", "item": _label(a), "before": "",
                         "now": f"{a['suggested_role']} ({a['confidence']}), {a['mac_vendor'] or 'vendor unknown'}",
                         "why_it_matters": "Check that this device is approved and add it to the asset register."})
        else:
            o = old_assets[k]
            if o["suggested_role"] != a["suggested_role"]:
                rows.append({"change": "Role changed", "item": _label(a), "before": o["suggested_role"],
                             "now": a["suggested_role"],
                             "why_it_matters": "The device behaves differently. Confirm what changed on it."})
            if o.get("mac") and a.get("mac") and o["mac"] != a["mac"]:
                rows.append({"change": "MAC address changed", "item": _label(a), "before": o["mac"], "now": a["mac"],
                             "why_it_matters": "A replaced device, or another device using this IP address."})
    for k, o in old_assets.items():
        if k not in new_assets:
            rows.append({"change": "Not seen any more", "item": _label(o), "before": o["suggested_role"], "now": "",
                         "why_it_matters": "Removed, switched off, or just quiet during this capture."})

    old_convs = {_conv_key(c) for c in old["conversations"]}
    names = {k: _label(a) for k, a in {**old_assets, **new_assets}.items()}
    for c in new["conversations"]:
        k = _conv_key(c)
        if k not in old_convs:
            port = f" port {c['port']}" if c.get("port") else ""
            rows.append({"change": "New connection", "item": f"{names.get(k[0], k[0])} -> {names.get(k[1], k[1])}",
                         "before": "", "now": f"{c['protocol']}{port}",
                         "why_it_matters": "A new path. Check that it is expected and allowed at the zone boundary."})

    order = {"New device": 0, "MAC address changed": 1, "Role changed": 2, "New connection": 3, "Not seen any more": 4}
    rows.sort(key=lambda r: (order[r["change"]], r["item"]))
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["change"]] = counts.get(r["change"], 0) + 1
    return {
        "baseline_files": old.get("capture", {}).get("files", []),
        "baseline_period": f"{old.get('capture', {}).get('start', '')} to {old.get('capture', {}).get('end', '')}",
        "counts": counts,
        "rows": rows,
    }
