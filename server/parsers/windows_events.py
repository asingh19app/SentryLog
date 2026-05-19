"""
Windows Event Log JSON parser.

Real Windows .evtx files are binary and would be parsed with python-evtx;
SOCs usually ship JSON-exported events through agents (Sysmon, NXLog,
Winlogbeat). This parser handles the JSON-lines shape those agents emit.

Event IDs we care about:
    4624  Account successfully logged on
    4625  Account failed to log on
    4672  Special privileges assigned to new logon
    4688  New process created
"""

import json
from datetime import datetime
from typing import Iterator

from ..geoip import lookup as geoip_lookup
from ..models import EventOutcome, EventSource, NormalizedEvent

_INTERESTING_EVENTS = {4624, 4625, 4672, 4688}


def parse_line(line: str) -> NormalizedEvent | None:
    line = line.strip()
    if not line:
        return None
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return None

    event_id = record.get("EventID")
    if event_id not in _INTERESTING_EVENTS:
        return None

    try:
        ts = datetime.fromisoformat(record["TimeCreated"].replace("Z", "+00:00"))
        ts = ts.replace(tzinfo=None)  # store naive UTC
    except (KeyError, ValueError):
        return None

    user = record.get("User")
    ip = record.get("SourceIP")
    host = record.get("Computer")

    if event_id == 4624:
        action = "logon"
        outcome = EventOutcome.success
    elif event_id == 4625:
        action = "logon"
        outcome = EventOutcome.failure
    elif event_id == 4672:
        action = "privilege_assigned"
        outcome = EventOutcome.info
    elif event_id == 4688:
        action = "process_created"
        outcome = EventOutcome.info
    else:
        return None

    return NormalizedEvent(
        timestamp=ts,
        source=EventSource.windows_event,
        user=user,
        src_ip=ip,
        src_country=geoip_lookup(ip),
        action=action,
        outcome=outcome,
        host=host,
        process=record.get("ProcessName") or record.get("CommandLine"),
        raw=line,
    )


def parse_file(path: str) -> Iterator[NormalizedEvent]:
    with open(path) as f:
        for line in f:
            evt = parse_line(line)
            if evt:
                yield evt
