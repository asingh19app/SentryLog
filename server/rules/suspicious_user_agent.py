"""
R005 — Suspicious User Agent
MITRE ATT&CK: T1595.002 / T1190

Flags any HTTP request whose User-Agent string matches a known offensive
security tool. Most scanners don't bother to spoof their UA by default,
and even when they do, the default UA appearing in logs is essentially a
free finding.
"""

import re

from ..models import Alert, Severity
from .base import Rule

SUSPICIOUS_UA_PATTERNS = [
    (re.compile(r"\bsqlmap\b", re.I),    "SQL injection scanner"),
    (re.compile(r"\bnikto\b", re.I),     "Web vulnerability scanner"),
    (re.compile(r"\bmasscan\b", re.I),   "Mass port/service scanner"),
    (re.compile(r"\bnmap\b", re.I),      "Network scanner"),
    (re.compile(r"\bgobuster\b", re.I),  "Directory brute-forcer"),
    (re.compile(r"\bdirbuster\b", re.I), "Directory brute-forcer"),
    (re.compile(r"\bwpscan\b", re.I),    "WordPress vulnerability scanner"),
    (re.compile(r"\bhydra\b", re.I),     "Credential brute-forcer"),
    (re.compile(r"\bmetasploit\b", re.I),"Exploitation framework"),
]


class SuspiciousUserAgent(Rule):
    rule_id = "R005_suspicious_user_agent"
    rule_name = "Offensive Security Tool User-Agent"
    mitre_technique = "T1595.002"
    description = (
        "An HTTP request was received with a User-Agent string matching a "
        "known offensive security tool."
    )

    def evaluate(self, events):
        alerts: list[Alert] = []
        seen: set[tuple[str, str]] = set()       # (ip, tool) — one alert per pair

        for e in events:
            if e.action != "http_request" or not e.user_agent:
                continue
            for pattern, tool_desc in SUSPICIOUS_UA_PATTERNS:
                if pattern.search(e.user_agent):
                    key = (e.src_ip or "", tool_desc)
                    if key in seen:
                        continue
                    seen.add(key)

                    # Gather every event from this IP with this UA pattern
                    related = [
                        ev for ev in events
                        if ev.src_ip == e.src_ip
                        and ev.user_agent
                        and pattern.search(ev.user_agent)
                    ]
                    alerts.append(Alert(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        mitre_technique=self.mitre_technique,
                        severity=Severity.high,
                        title=f"{tool_desc} detected from {e.src_ip}",
                        description=(
                            f"User-Agent matching {tool_desc} pattern observed "
                            f"in {len(related)} request(s) from {e.src_ip} "
                            f"({e.src_country or 'unknown'}). UA: '{e.user_agent}'."
                        ),
                        src_ip=e.src_ip,
                        event_ids=[ev.id for ev in related if ev.id is not None],
                        event_count=len(related),
                    ))
                    break
        return alerts
