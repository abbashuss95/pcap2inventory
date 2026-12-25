"""MAC address vendor lookup from the IEEE OUI listing bundled with the package."""

from __future__ import annotations

import gzip
from functools import lru_cache
from importlib import resources


@lru_cache(maxsize=1)
def _table() -> dict[str, str]:
    raw = resources.files("pcap2inventory").joinpath("data/oui.tsv.gz").read_bytes()
    table = {}
    for line in gzip.decompress(raw).decode("utf-8").splitlines():
        if line and not line.startswith("#"):
            prefix, _, org = line.partition("\t")
            table[prefix] = org.strip().rstrip(",")
    return table


def vendor(mac: str | None) -> str | None:
    """Return the registered organisation for a MAC address, or a hint for special addresses."""
    if not mac:
        return None
    hexs = mac.replace(":", "").replace("-", "").upper()
    if len(hexs) < 6:
        return None
    first = int(hexs[0:2], 16)
    if first & 0x01:
        return "(multicast/broadcast address)"
    if first & 0x02:
        return "(locally administered or randomised MAC)"
    return _table().get(hexs[:6])


def is_unicast_mac(mac: str | None) -> bool:
    return bool(mac) and not int(mac[0:2], 16) & 0x01  # type: ignore[index]
