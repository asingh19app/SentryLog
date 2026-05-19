"""
R001 — SSH Brute Force
MITRE ATT&CK: T1110.001 (Brute Force: Password Guessing)

Fires when a single source IP produces 5 or more failed authentication
attempts within a 10-minute window. Detects:
  - Linux SSH password failures from auth.log
  - Windows 4625 logon failures
"""

from datetime import timedelta

from ..models import Alert, EventOutcome, Severity
from .base import Rule

FAILURE_THRESHOLD = 5
WINDOW = timedelta(minutes=10)


class SSHBruteForce(Rule):
    rule_id = "R001_ssh_bruteforce"
    rule_name = "SSH Brute Force"
    mitre_technique = "T1110.001"
    description = (
        f"Single source IP produced ≥{FAILURE_THRESHOLD} failed authentications "
        f"within {int(WINDOW.total_seconds() // 60)} minutes."
    )

    def evaluate(self, events):
        # Filter to failed login events with a source IP
        failures = [
            e for e in events
            if e.action in ("ssh_login", "logon")
            and e.outcome == EventOutcome.failure
            and e.src_ip is not None
        ]

        # Group by source IP, sweep a sliding window
        by_ip: dict[str, list] = {}
        for e in failures:
            by_ip.setdefault(e.src_ip, []).append(e)

        alerts: list[Alert] = []
        for ip, evts in by_ip.items():
            evts.sort(key=lambda e: e.timestamp)
            # Single-pass: find any window of size FAILURE_THRESHOLD that
            # falls within WINDOW seconds. If found, emit one alert per IP
            # (don't multi-alert on the same campaign).
            for i in range(len(evts) - FAILURE_THRESHOLD + 1):
                window_evts = evts[i : i + FAILURE_THRESHOLD]
                span = window_evts[-1].timestamp - window_evts[0].timestamp
                if span <= WINDOW:
                    users_targeted = sorted({e.user for e in evts if e.user})
                    alerts.append(Alert(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        mitre_technique=self.mitre_technique,
                        severity=Severity.high,
                        title=f"SSH brute force from {ip}",
                        description=(
                            f"{len(evts)} failed login attempt(s) from {ip} "
                            f"({evts[0].src_country or 'unknown'}) targeting "
                            f"{len(users_targeted)} user(s): "
                            f"{', '.join(users_targeted[:8])}"
                            f"{'…' if len(users_targeted) > 8 else ''}."
                        ),
                        src_ip=ip,
                        event_ids=[e.id for e in evts if e.id is not None],
                        event_count=len(evts),
                    ))
                    break  # one alert per source IP
        return alerts
