"""
Linux /var/log/auth.log parser.

Handles the line shapes we care about for detection:
  - SSH accepted/failed password and pubkey
  - sudo command invocation
  - pam_unix session opened/closed

Auth.log timestamps have no year, so we resolve them against a reference
year (defaults to current year). For production this would also need
year-rollover handling near Dec/Jan.
"""

import re
from datetime import datetime
from typing import Iterator

from ..geoip import lookup as geoip_lookup
from ..models import EventOutcome, EventSource, NormalizedEvent

# May 19 10:15:32 web-prod-01 sshd[13104]: Failed password for invalid user admin from 185.220.101.45 port 41284 ssh2
_PREFIX = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[\w\-/]+)(?:\[\d+\])?:\s+(?P<msg>.+)$"
)

_SSH_FAILED = re.compile(
    r"^Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
_SSH_ACCEPTED = re.compile(
    r"^Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)
_SUDO = re.compile(
    r"^(?P<user>\S+)\s*:\s*TTY=\S+\s*;\s*PWD=\S+\s*;\s*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<command>.+)$"
)
_PAM_SESSION = re.compile(
    r"^pam_unix\([\w]+:session\): session (?P<state>opened|closed) for user (?P<user>\S+)"
)

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def _parse_timestamp(month: str, day: str, time: str, ref_year: int) -> datetime:
    m = _MONTHS[month]
    d = int(day)
    hh, mm, ss = (int(x) for x in time.split(":"))
    return datetime(ref_year, m, d, hh, mm, ss)


def parse_line(line: str, ref_year: int) -> NormalizedEvent | None:
    line = line.rstrip("\n")
    if not line.strip():
        return None
    pm = _PREFIX.match(line)
    if not pm:
        return None

    ts = _parse_timestamp(pm["month"], pm["day"], pm["time"], ref_year)
    host = pm["host"]
    process = pm["process"]
    msg = pm["msg"]

    # SSH failed
    m = _SSH_FAILED.match(msg)
    if m and process == "sshd":
        ip = m["ip"]
        return NormalizedEvent(
            timestamp=ts,
            source=EventSource.auth_log,
            user=m["user"],
            src_ip=ip,
            src_country=geoip_lookup(ip),
            action="ssh_login",
            outcome=EventOutcome.failure,
            host=host,
            process=process,
            raw=line,
        )

    # SSH accepted
    m = _SSH_ACCEPTED.match(msg)
    if m and process == "sshd":
        ip = m["ip"]
        return NormalizedEvent(
            timestamp=ts,
            source=EventSource.auth_log,
            user=m["user"],
            src_ip=ip,
            src_country=geoip_lookup(ip),
            action="ssh_login",
            outcome=EventOutcome.success,
            host=host,
            process=process,
            raw=line,
        )

    # sudo invocation
    m = _SUDO.match(msg)
    if m and process == "sudo":
        return NormalizedEvent(
            timestamp=ts,
            source=EventSource.auth_log,
            user=m["user"],
            action="sudo",
            outcome=EventOutcome.info,
            host=host,
            target_user=m["target"],
            process=m["command"],
            raw=line,
        )

    # PAM session
    m = _PAM_SESSION.match(msg)
    if m:
        return NormalizedEvent(
            timestamp=ts,
            source=EventSource.auth_log,
            user=m["user"],
            action=f"session_{m['state']}",
            outcome=EventOutcome.info,
            host=host,
            process=process,
            raw=line,
        )

    return None  # silently skip unmatched lines


def parse_file(path: str, ref_year: int) -> Iterator[NormalizedEvent]:
    with open(path) as f:
        for line in f:
            evt = parse_line(line, ref_year)
            if evt:
                yield evt
