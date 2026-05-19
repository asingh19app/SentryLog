"""
R007 — Suspicious Privileged Command
MITRE ATT&CK: T1548 (Abuse Elevation Control Mechanism) / T1003 (Credential Access)

Flags sudo commands matching known post-compromise patterns: reading shadow
files, modifying sudoers, fetching remote payloads, enumerating SUID
binaries. These are textbook actions a compromised account takes after a
successful breach.
"""

import re

from ..models import Alert, Severity
from .base import Rule

SUSPICIOUS_COMMAND_PATTERNS = [
    (re.compile(r"/etc/shadow"),                    "credential dump (read /etc/shadow)"),
    (re.compile(r"/etc/sudoers"),                   "sudoers modification"),
    (re.compile(r"\bwget\s+http"),                  "remote payload download via wget"),
    (re.compile(r"\bcurl\s+.*http"),                "remote payload download via curl"),
    (re.compile(r"\bnc\s+-l"),                      "netcat listener (potential reverse shell)"),
    (re.compile(r"find\s+/\s+-perm\s+-4000"),       "SUID binary enumeration"),
    (re.compile(r"chmod\s+\+s"),                    "SUID bit being set"),
    (re.compile(r"\bbase64\s+-d"),                  "base64-encoded payload execution"),
    (re.compile(r"history\s+-c"),                   "shell history being cleared"),
    (re.compile(r"rm\s+.*\.bash_history"),          "bash history being deleted"),
]


class SuspiciousPrivilegedCommand(Rule):
    rule_id = "R007_suspicious_privileged_command"
    rule_name = "Suspicious Privileged Command"
    mitre_technique = "T1548 / T1003"
    description = (
        "A privileged command matching a known post-compromise pattern was "
        "executed (credential access, payload download, SUID enumeration, "
        "log tampering)."
    )

    def evaluate(self, events):
        alerts: list[Alert] = []
        for e in events:
            if e.action != "sudo" or not e.process:
                continue
            cmd = e.process
            for pattern, label in SUSPICIOUS_COMMAND_PATTERNS:
                if pattern.search(cmd):
                    alerts.append(Alert(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        mitre_technique=self.mitre_technique,
                        severity=Severity.high,
                        title=f"{e.user} ran suspicious sudo: {label}",
                        description=(
                            f"User '{e.user}' invoked sudo for a command "
                            f"matching '{label}'. Full command: {cmd}"
                        ),
                        user=e.user,
                        event_ids=[e.id] if e.id else [],
                        event_count=1,
                    ))
                    break
        return alerts
