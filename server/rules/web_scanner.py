"""
R004 — Web Reconnaissance / Vulnerability Scanner
MITRE ATT&CK: T1595.002 (Active Scanning: Vulnerability Scanning) / T1190

Fires when a single source IP receives ≥10 4xx (client error) HTTP responses
within a 5-minute window. Vulnerability scanners and recon tools generate
high 4xx rates as they probe for common paths (/.env, /wp-admin,
/phpmyadmin, /.git, etc.) that don't exist on the target.
"""

from collections import Counter
from datetime import timedelta

from ..models import Alert, Severity
from .base import Rule

ERROR_THRESHOLD = 10
WINDOW = timedelta(minutes=5)


class WebScanner(Rule):
    rule_id = "R004_web_scanner"
    rule_name = "Web Vulnerability Scanner"
    mitre_technique = "T1595.002"
    description = (
        f"Single source IP received ≥{ERROR_THRESHOLD} HTTP 4xx responses "
        f"within {int(WINDOW.total_seconds() // 60)} minutes — consistent "
        f"with directory enumeration or vulnerability scanning."
    )

    def evaluate(self, events):
        errors = [
            e for e in events
            if e.action == "http_request"
            and e.http_status is not None
            and 400 <= e.http_status < 500
            and e.src_ip
        ]

        by_ip: dict[str, list] = {}
        for e in errors:
            by_ip.setdefault(e.src_ip, []).append(e)

        alerts: list[Alert] = []
        for ip, evts in by_ip.items():
            evts.sort(key=lambda e: e.timestamp)
            for i in range(len(evts) - ERROR_THRESHOLD + 1):
                window_evts = evts[i : i + ERROR_THRESHOLD]
                span = window_evts[-1].timestamp - window_evts[0].timestamp
                if span <= WINDOW:
                    # Use the full set of error events for this IP, not just
                    # the first triggering window
                    paths = Counter(e.http_path for e in evts)
                    top_paths = ", ".join(p for p, _ in paths.most_common(5))
                    alerts.append(Alert(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        mitre_technique=self.mitre_technique,
                        severity=Severity.medium,
                        title=f"Web scanner activity from {ip}",
                        description=(
                            f"{len(evts)} HTTP error responses to {ip} "
                            f"({evts[0].src_country or 'unknown'}). "
                            f"Top probed paths: {top_paths}."
                        ),
                        src_ip=ip,
                        event_ids=[e.id for e in evts if e.id is not None],
                        event_count=len(evts),
                    ))
                    break
        return alerts
