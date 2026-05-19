"""
SentryLog — FastAPI app.

Endpoints:
  POST /api/ingest/samples     — load all three bundled sample log files
  POST /api/scan               — re-run every rule against current events
  POST /api/reset              — clear events and alerts
  GET  /api/events             — paginated events list (filterable)
  GET  /api/alerts             — alerts list (filterable by severity, rule)
  GET  /api/alerts/{id}        — alert detail with related event rows
  GET  /api/stats              — dashboard summary metrics
  GET  /api/rules              — catalog of every detection rule
  GET  /api/health             — liveness probe
  GET  /                       — serve the dashboard UI
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import db, engine, ingest

PUBLIC_DIR = Path(__file__).parent.parent / "public"

app = FastAPI(title="SentryLog", version="0.1.0",
              description="Mini SIEM for log-based threat detection")

db.init_db()


# ---------- ingest + scan ----------

@app.post("/api/ingest/samples")
async def post_ingest_samples() -> dict:
    """Load the three bundled sample log files and run all detection rules."""
    db.truncate_events()
    db.truncate_alerts()
    counts = ingest.ingest_samples()
    # Re-run detection
    alerts = engine.run(db.all_events())
    for a in alerts:
        db.insert_alert(a)
    return {
        "ok": True,
        "ingested": counts,
        "total_events": sum(counts.values()),
        "alerts_fired": len(alerts),
    }


@app.post("/api/scan")
async def post_scan() -> dict:
    """Re-run all detection rules over currently-stored events."""
    db.truncate_alerts()
    alerts = engine.run(db.all_events())
    for a in alerts:
        db.insert_alert(a)
    return {"ok": True, "alerts_fired": len(alerts)}


@app.post("/api/reset")
async def post_reset() -> dict:
    """Clear all events and alerts."""
    db.truncate_events()
    db.truncate_alerts()
    return {"ok": True}


# ---------- read endpoints ----------

@app.get("/api/events")
async def get_events(
    limit: int = Query(200, le=1000),
    offset: int = 0,
    source: Optional[str] = None,
    src_ip: Optional[str] = None,
    user: Optional[str] = None,
) -> dict:
    rows = db.list_events(limit=limit, offset=offset, source=source,
                          src_ip=src_ip, user=user)
    return {"events": rows, "count": len(rows)}


@app.get("/api/alerts")
async def get_alerts(
    limit: int = Query(200, le=1000),
    severity: Optional[str] = None,
    rule_id: Optional[str] = None,
) -> dict:
    rows = db.list_alerts(limit=limit, severity=severity, rule_id=rule_id)
    return {"alerts": rows, "count": len(rows)}


@app.get("/api/alerts/{alert_id}")
async def get_alert(alert_id: int) -> dict:
    alert = db.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="alert not found")
    related_events = db.get_events_by_ids(alert["event_ids"])
    return {"alert": alert, "events": related_events}


@app.get("/api/stats")
async def get_stats() -> dict:
    return {
        "events_by_source":   db.event_counts_by_source(),
        "alerts_by_severity": db.alert_counts_by_severity(),
        "alerts_by_rule":     db.alert_counts_by_rule(),
        "top_source_ips":     db.top_source_ips(limit=8),
    }


@app.get("/api/rules")
async def get_rules() -> dict:
    return {"rules": engine.rule_catalog()}


@app.get("/api/health")
async def health() -> dict:
    return {"ok": True, "rules_loaded": len(engine.RULES)}


# ---------- static frontend ----------

app.mount("/static", StaticFiles(directory=PUBLIC_DIR), name="static")


@app.get("/")
async def root() -> FileResponse:
    return FileResponse(PUBLIC_DIR / "index.html")
