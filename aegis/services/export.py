"""Full data export.

One JSON file holds every business table, and evidence files are copied to a
sibling directory. Password hashes and login sessions are deliberately left
out: an export is for review and migration, not for cloning credentials.
"""

from __future__ import annotations

import json
from datetime import date, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis import __version__
from aegis.config import Settings
from aegis.models import (
    Asset,
    AssetThreat,
    AuditEvent,
    Client,
    Control,
    ControlFramework,
    Engagement,
    EvidenceFile,
    RemediationTask,
    Report,
    RiskAppetite,
    RiskAssessment,
    RiskControlLink,
    RiskItem,
    SoAEntry,
    Stakeholder,
    Threat,
    User,
)
from aegis.util.time import as_iso, utcnow

EXPORTED_MODELS = (
    ("clients", Client),
    ("engagements", Engagement),
    ("stakeholders", Stakeholder),
    ("assets", Asset),
    ("threats", Threat),
    ("asset_threats", AssetThreat),
    ("risk_appetite", RiskAppetite),
    ("risk_assessments", RiskAssessment),
    ("risk_items", RiskItem),
    ("control_frameworks", ControlFramework),
    ("controls", Control),
    ("soa_entries", SoAEntry),
    ("risk_control_links", RiskControlLink),
    ("remediation_tasks", RemediationTask),
    ("evidence_files", EvidenceFile),
    ("reports", Report),
    ("users", User),
    ("audit_events", AuditEvent),
)

EXCLUDED_COLUMNS = {"password_hash"}


def export_bundle(settings: Settings, db: Session, out: str | Path) -> dict:
    out = Path(out).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    tables: dict[str, list[dict]] = {}
    for name, model in EXPORTED_MODELS:
        rows = db.execute(select(model)).scalars()
        tables[name] = [_row_payload(row) for row in rows]
    payload = {
        "app": "AegisGRC",
        "version": __version__,
        "exported_at": as_iso(utcnow()),
        "tables": tables,
    }
    out.write_text(
        json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2),
        encoding="utf-8",
    )
    evidence_dir = out.with_name(f"{out.name}.evidence")
    files = _copy_evidence(settings.evidence_path, evidence_dir)
    return {
        "path": str(out),
        "evidence": str(evidence_dir),
        "evidence_files": files,
        "tables": {name: len(rows) for name, rows in tables.items()},
    }


def _row_payload(row: object) -> dict:
    payload = {}
    for column in row.__table__.columns:
        if column.name in EXCLUDED_COLUMNS:
            continue
        payload[column.name] = _value(getattr(row, column.name))
    return payload


def _value(value: object) -> object:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    return value


def _copy_evidence(source: Path, target: Path) -> int:
    target.mkdir(parents=True, exist_ok=True)
    if not source.is_dir():
        return 0
    copied = 0
    for path in source.rglob("*"):
        if not path.is_file():
            continue
        destination = target / path.relative_to(source)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(path.read_bytes())
        copied += 1
    return copied
