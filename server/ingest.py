"""
Ingest pipeline: file → parser → event → DB.

For the demo, we ship three sample log files in /samples and a single
helper that loads all of them. In production this is replaced by a
streaming agent (Filebeat / Fluent Bit) writing into Kafka or directly
into the event store.
"""

from datetime import datetime
from pathlib import Path

from . import db
from .models import NormalizedEvent
from .parsers import access_log, auth_log, windows_events

SAMPLES_DIR = Path(__file__).parent.parent / "samples"


def ingest_auth_log(path: str, ref_year: int | None = None) -> int:
    """Parse a Linux auth.log file and persist every event. Returns row count."""
    if ref_year is None:
        ref_year = datetime.utcnow().year
    n = 0
    for evt in auth_log.parse_file(path, ref_year):
        evt.id = db.insert_event(evt)
        n += 1
    return n


def ingest_access_log(path: str) -> int:
    """Parse an Apache/Nginx access log and persist every event."""
    n = 0
    for evt in access_log.parse_file(path):
        evt.id = db.insert_event(evt)
        n += 1
    return n


def ingest_windows_events(path: str) -> int:
    """Parse a Windows Event Log JSONL file and persist every event."""
    n = 0
    for evt in windows_events.parse_file(path):
        evt.id = db.insert_event(evt)
        n += 1
    return n


def ingest_samples() -> dict[str, int]:
    """Load all three sample files. Returns count per source."""
    return {
        "auth_log":      ingest_auth_log(str(SAMPLES_DIR / "auth.log"), ref_year=2026),
        "access_log":    ingest_access_log(str(SAMPLES_DIR / "access.log")),
        "windows_event": ingest_windows_events(str(SAMPLES_DIR / "windows-events.jsonl")),
    }
