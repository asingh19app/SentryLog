"""
Apache / Nginx access log parser.

Targets the Combined Log Format:
  REMOTE_HOST - REMOTE_USER [TIME_LOCAL] "REQUEST" STATUS BYTES "REFERER" "USER_AGENT"

Example:
  192.168.1.42 - adeshvir [19/May/2026:08:14:32 -0500] "GET /dashboard HTTP/1.1"
    200 4521 "https://example.com/" "Mozilla/5.0 ..."
"""

import re
from datetime import datetime
from typing import Iterator

from ..geoip import lookup as geoip_lookup
from ..models import EventOutcome, EventSource, NormalizedEvent

_LINE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+'
    r'(?P<status>\d+)\s+\S+\s+'
    r'"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)"'
)

# 19/May/2026:08:14:32 -0500
_TS_FMT = "%d/%b/%Y:%H:%M:%S %z"


def parse_line(line: str) -> NormalizedEvent | None:
    line = line.rstrip("\n")
    if not line.strip():
        return None
    m = _LINE.match(line)
    if not m:
        return None

    try:
        ts = datetime.strptime(m["ts"], _TS_FMT).replace(tzinfo=None)
    except ValueError:
        return None

    status = int(m["status"])
    user = m["user"] if m["user"] != "-" else None
    ip = m["ip"]

    if status >= 500:
        outcome = EventOutcome.failure
    elif status >= 400:
        outcome = EventOutcome.failure
    else:
        outcome = EventOutcome.success

    return NormalizedEvent(
        timestamp=ts,
        source=EventSource.access_log,
        user=user,
        src_ip=ip,
        src_country=geoip_lookup(ip),
        action="http_request",
        outcome=outcome,
        http_status=status,
        http_path=m["path"],
        http_method=m["method"],
        user_agent=m["ua"],
        raw=line,
    )


def parse_file(path: str) -> Iterator[NormalizedEvent]:
    with open(path) as f:
        for line in f:
            evt = parse_line(line)
            if evt:
                yield evt
