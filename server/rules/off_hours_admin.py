"""
R006 — Off-Hours Privileged Activity
MITRE ATT&CK: T1078 (Valid Accounts) — anomaly on time-of-day

Privileged commands (sudo, Windows special-privilege assignment) executed
outside normal business hours warrant review. Default window is 06:00-21:00
local time; events outside that range fire an alert. Tunable via
BUSINESS_START / BUSINESS_END.

Not by itself an incident — it's a low-severity finding meant to surface
in a queue an analyst triages, not page anyone.
"""

from ..models import Alert, Severity
from .base import Rule

BUSINESS_START = 6   # 06:00 local
BUSINESS_END = 21    # 21:00 local


class OffHoursAdmin(Rule):
    rule_id = "R006_off_hours_admin"
    rule_name = "Off-Hours Privileged Activity"
    mitre_technique = "T1078"
    description = (
        f"A user invoked a privileged action (sudo / Windows privilege "
        f"assignment) outside business hours ({BUSINESS_START:02d}:00–"
        f"{BUSINESS_END:02d}:00 local time)."
    )

    def evaluate(self, events):
        priv_events = [
            e for e in events
            if e.action in ("sudo", "privilege_assigned", "process_created")
            and (e.timestamp.hour < BUSINESS_START or e.timestamp.hour >= BUSINESS_END)
        ]

        # Group by user → one alert per user per off-hours session
        by_user: dict[str, list] = {}
        for e in priv_events:
            if e.user:
                by_user.setdefault(e.user, []).append(e)

        alerts: list[Alert] = []
        for user, evts in by_user.items():
            evts.sort(key=lambda e: e.timestamp)
            first = evts[0]
            alerts.append(Alert(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                mitre_technique=self.mitre_technique,
                severity=Severity.low,
                title=f"Off-hours privileged activity by {user}",
                description=(
                    f"User '{user}' performed {len(evts)} privileged action(s) "
                    f"outside business hours, starting "
                    f"{first.timestamp.strftime('%Y-%m-%d %H:%M:%S')}. "
                    f"First command: {first.process or first.action}."
                ),
                user=user,
                event_ids=[e.id for e in evts if e.id is not None],
                event_count=len(evts),
            ))
        return alerts
