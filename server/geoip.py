"""
Lightweight offline GeoIP lookup.

In a production SOC this would use MaxMind GeoLite2 or a paid Geo feed.
For the demo we ship a small JSON of known CIDR → country mappings sufficient
to demonstrate geolocation-based detection without an external dependency.
"""

import ipaddress
import json
from pathlib import Path
from typing import Optional

_DATA_PATH = Path(__file__).parent / "data" / "asn_country.json"
_PREFIXES: list[tuple[ipaddress._BaseNetwork, str]] = []


def _load() -> None:
    if _PREFIXES:
        return
    with open(_DATA_PATH) as f:
        data = json.load(f)
    for entry in data["prefixes"]:
        _PREFIXES.append((ipaddress.ip_network(entry["cidr"]), entry["country"]))


def lookup(ip: Optional[str]) -> Optional[str]:
    """Return ISO country code for an IP, or None if unknown."""
    if not ip:
        return None
    _load()
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for network, country in _PREFIXES:
        if addr in network:
            return country
    return "UNKNOWN"
