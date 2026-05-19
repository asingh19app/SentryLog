"""
R002 — Successful Login After Repeated Failures
MITRE ATT&CK: T1110 + T1078 (Valid Accounts)

Fires when a source IP has at least 3 failed logins for a user within 30
minutes, immediately followed by a successful login for the SAME user from
the SAME IP. This is the strongest signal of a successful credential-stuffing
or brute-force attack — much higher fidelity than failures alone.
"""

from datetime import timedelta

from ..models import Alert, EventOutcome, Severity
from .base import Rule

FAILURE_THRESHOLD = 3
WINDOW = timedelta(minutes=30)


class SuccessfulAfterFailures(Rule):
    rule_id = "R002_successful_after_failures"
    rule_name = "Successful Login After Repeated Failures"
    mitre_technique = "T1110 / T1078"
    description = (
        f"A user successfully logged in from an IP that had ≥{FAILURE_THRESHOLD} "
        f"failed login attempts for that same user within the prior "
        f"{int(WINDOW.total_seconds() // 60)} minutes."
    )

    def evaluate(self, events):
        # Index login events by (user, ip)
        login_events = [
            e for e in events
            if e.action in ("ssh_login", "logon") and e.user and e.src_ip
        ]
        login_events.sort(key=lambda e: e.timestamp)

        alerts: list[Alert] = []
        seen_pairs: set[tuple[str, str]] = set()

        for i, e in enumerate(login_events):
            if e.outcome != EventOutcome.success:
                continue
            key = (e.user, e.src_ip)
            if key in seen_pairs:
                continue  # don't double-alert on the same compromised pair

            # Count failures for same (user, ip) in the WINDOW before this success
            window_start = e.timestamp - WINDOW
            preceding_failures = [
                p for p in login_events[:i]
                if p.user == e.user
                and p.src_ip == e.src_ip
                and p.outcome == EventOutcome.failure
                and p.timestamp >= window_start
            ]
            if len(preceding_failures) >= FAILURE_THRESHOLD:
                seen_pairs.add(key)
                related = preceding_failures + [e]
                alerts.append(Alert(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    mitre_technique=self.mitre_technique,
                    severity=Severity.critical,
                    title=f"Possible account takeover: {e.user} from {e.src_ip}",
                    description=(
                        f"User '{e.user}' succeeded after {len(preceding_failures)} "
                        f"failed attempts from {e.src_ip} "
                        f"({e.src_country or 'unknown'}). Treat as suspected "
                        f"credential compromise — review session activity, "
                        f"rotate password, audit privileges."
                    ),
                    src_ip=e.src_ip,
                    user=e.user,
                    event_ids=[ev.id for ev in related if ev.id is not None],
                    event_count=len(related),
                ))
        return alerts
