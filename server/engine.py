"""
Detection engine.

Loads every Rule subclass and runs them over the full event stream. The
engine itself stays simple — rules are stateless functions over event lists.

Returns a flat list of Alerts; callers (or main.py) persist them.
"""

from .models import Alert, NormalizedEvent
from .rules.base import Rule
from .rules.geo_anomaly import GeoAnomaly
from .rules.off_hours_admin import OffHoursAdmin
from .rules.ssh_bruteforce import SSHBruteForce
from .rules.successful_after_failures import SuccessfulAfterFailures
from .rules.suspicious_privileged_command import SuspiciousPrivilegedCommand
from .rules.suspicious_user_agent import SuspiciousUserAgent
from .rules.web_scanner import WebScanner

RULES: list[Rule] = [
    SSHBruteForce(),
    SuccessfulAfterFailures(),
    GeoAnomaly(),
    WebScanner(),
    SuspiciousUserAgent(),
    OffHoursAdmin(),
    SuspiciousPrivilegedCommand(),
]


def run(events: list[NormalizedEvent]) -> list[Alert]:
    """Run every rule against the event stream, return all produced alerts."""
    events_sorted = sorted(events, key=lambda e: e.timestamp)
    out: list[Alert] = []
    for rule in RULES:
        out.extend(rule.evaluate(events_sorted))
    return out


def rule_catalog() -> list[dict]:
    """Metadata about each loaded rule, for the UI."""
    return [
        {
            "rule_id": r.rule_id,
            "rule_name": r.rule_name,
            "mitre_technique": r.mitre_technique,
            "description": r.description,
        }
        for r in RULES
    ]
