"""
Normalized event and alert models.

Every log source is parsed into a `NormalizedEvent` so that detection rules
can run against a single shape regardless of whether the source was an SSH
auth.log, an Apache access log, or a Windows Event Log JSON record.

The schema is deliberately flat and string-typed where possible: SIEM
rules are easier to express against simple field equality than against
nested types.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class EventSource(str, Enum):
    """Where the event came from."""
    auth_log = "auth_log"            # Linux SSH/sudo
    access_log = "access_log"        # Apache/Nginx HTTP
    windows_event = "windows_event"  # Windows Event Log


class EventOutcome(str, Enum):
    """High-level outcome classification, normalized across sources."""
    success = "success"
    failure = "failure"
    info = "info"


class Severity(str, Enum):
    """Alert severity. Ordered low → high."""
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class NormalizedEvent(BaseModel):
    """A single security event in the normalized shape rules run against."""

    timestamp: datetime
    source: EventSource

    # Actor: who did the thing
    user: Optional[str] = None
    src_ip: Optional[str] = None
    src_country: Optional[str] = None  # populated by geoip enrichment

    # Action: what happened
    action: str                                # "ssh_login", "sudo", "http_request", "logon", etc.
    outcome: EventOutcome = EventOutcome.info

    # Target / context
    host: Optional[str] = None                 # destination host or service name
    target_user: Optional[str] = None          # e.g., sudo TO this user
    http_status: Optional[int] = None
    http_path: Optional[str] = None
    http_method: Optional[str] = None
    user_agent: Optional[str] = None
    process: Optional[str] = None

    # The unparsed line for forensic display
    raw: str

    # Filled in after persistence
    id: Optional[int] = None


class Alert(BaseModel):
    """A detection finding produced by a rule."""

    id: Optional[int] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    rule_id: str                          # e.g., "ssh_bruteforce"
    rule_name: str                        # human-readable
    mitre_technique: Optional[str] = None # e.g., "T1110.001"
    severity: Severity
    title: str                            # one-line summary
    description: str                      # longer explanation
    src_ip: Optional[str] = None
    user: Optional[str] = None
    event_ids: list[int] = Field(default_factory=list)  # related events
    event_count: int = 0
