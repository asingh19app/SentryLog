"""
R003 — Geolocation Anomaly (Impossible Travel / Unusual Country)
MITRE ATT&CK: T1078 (Valid Accounts)

For each user, build a "known countries" set from their first N login events.
After the baseline is established, any successful login from a different
country fires the rule. Tunable: BASELINE_COUNT, IGNORE_PRIVATE.

This is a simplified version of the impossible-travel rule used by real
SIEMs like Microsoft Defender for Identity.
"""

from ..models import Alert, EventOutcome, Severity
from .base import Rule

BASELINE_COUNT = 1   # after the first known country, anything else is anomalous
PRIVATE_COUNTRIES = {"RFC1918", "LOCAL"}


class GeoAnomaly(Rule):
    rule_id = "R003_geo_anomaly"
    rule_name = "Login From Unusual Country"
    mitre_technique = "T1078"
    description = (
        "A user successfully logged in from a country not previously seen for "
        "that user's account."
    )

    def evaluate(self, events):
        successful_logins = [
            e for e in events
            if e.action in ("ssh_login", "logon")
            and e.outcome == EventOutcome.success
            and e.user
            and e.src_country
        ]
        successful_logins.sort(key=lambda e: e.timestamp)

        baseline: dict[str, set[str]] = {}     # user → set of known countries
        alerted_pairs: set[tuple[str, str]] = set()
        alerts: list[Alert] = []

        for e in successful_logins:
            known = baseline.setdefault(e.user, set())

            # Always trust private/local as legitimate; don't promote them
            # to the baseline but don't alert on them either.
            if e.src_country in PRIVATE_COUNTRIES:
                continue

            # First public country for this user → baseline, no alert
            if not known:
                known.add(e.src_country)
                continue

            if e.src_country not in known:
                pair = (e.user, e.src_country)
                if pair in alerted_pairs:
                    continue
                alerted_pairs.add(pair)
                alerts.append(Alert(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    mitre_technique=self.mitre_technique,
                    severity=Severity.medium,
                    title=f"{e.user} logged in from new country: {e.src_country}",
                    description=(
                        f"User '{e.user}' previously logged in only from "
                        f"{', '.join(sorted(known))}. This is the first "
                        f"successful login from {e.src_country} (source IP "
                        f"{e.src_ip}). Confirm with the user before assuming "
                        f"legitimate travel."
                    ),
                    src_ip=e.src_ip,
                    user=e.user,
                    event_ids=[e.id] if e.id else [],
                    event_count=1,
                ))
                known.add(e.src_country)  # don't keep alerting on the same new country
        return alerts
