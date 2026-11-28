"""Read-only operational diagnostics.

``aegis diagnose`` answers three questions an operator asks before a demo or a
handover: is the schema current, is the database internally consistent, and do
the evidence files and report digests still match their rows.
"""

from __future__ import annotations

import hashlib
import sqlite3
from contextlib import closing
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.config import Settings
from aegis.db import create_db_engine, schema_status
from aegis.models import EvidenceFile, Report
from aegis.storage.cas import EvidenceStore


def run_diagnostics(settings: Settings, db: Session) -> dict:
    checks: list[dict] = []
    database = settings.database_path
    checks.append(
        _check(
            "database",
            "ok" if database is not None and database.is_file() else "fail",
            str(database) if database is not None else settings.database_url,
        )
    )

    engine = create_db_engine(settings)
    try:
        status = schema_status(engine)
    finally:
        engine.dispose()
    checks.append(
        _check(
            "schema",
            "ok" if status["current"] == status["latest"] else "fail",
            f"{status['current']}/{status['latest']}",
        )
    )

    if database is not None and database.is_file():
        checks.extend(_sqlite_checks(database))
    else:
        checks.append(_check("integrity", "warn", "not a file-based SQLite database"))

    checks.append(_evidence_check(settings, db))
    checks.append(_report_check(db))
    checks.extend(_hardening_checks(settings))
    return {
        "checks": checks,
        "healthy": all(item["status"] != "fail" for item in checks),
    }


def _sqlite_checks(database: Path) -> list[dict]:
    with closing(sqlite3.connect(str(database))) as conn:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        violations = conn.execute("PRAGMA foreign_key_check").fetchall()
    return [
        _check("integrity", "ok" if integrity == "ok" else "fail", integrity),
        _check(
            "foreign_keys",
            "ok" if not violations else "fail",
            "no violations" if not violations else f"{len(violations)} violations",
        ),
    ]


def _evidence_check(settings: Settings, db: Session) -> dict:
    rows = list(db.execute(select(EvidenceFile)).scalars())
    store = EvidenceStore(settings.evidence_path)
    missing = [row.filename for row in rows if not store.exists(row.sha256)]
    referenced = {row.sha256 for row in rows}
    orphans = [
        path.name
        for path in settings.evidence_path.rglob("*")
        if path.is_file() and path.name not in referenced
    ]
    if missing:
        detail = f"missing {len(missing)}: " + ", ".join(missing[:3])
        return _check("evidence", "fail", detail)
    if orphans:
        return _check("evidence", "warn", f"{len(orphans)} unreferenced files")
    return _check("evidence", "ok", f"{len(rows)} files")


def _report_check(db: Session) -> dict:
    rows = list(db.execute(select(Report)).scalars())
    broken = [
        row.code
        for row in rows
        if hashlib.sha256(row.content.encode("utf-8")).hexdigest()
        != row.content_sha256
    ]
    if broken:
        return _check("reports", "fail", "digest mismatch: " + ", ".join(broken[:3]))
    return _check("reports", "ok", f"{len(rows)} reports")


def _hardening_checks(settings: Settings) -> list[dict]:
    if not settings.is_production:
        return [
            _check(
                "hardening",
                "ok",
                "development environment; production checks skipped",
            )
        ]
    checks = [
        _check(
            "cookie_secure",
            "ok" if settings.cookie_secure else "warn",
            "secure cookies enabled" if settings.cookie_secure else "AEGIS_COOKIE_SECURE is off",
        ),
        _check(
            "rate_limit",
            "warn",
            "login throttling uses process memory and is not shared across workers",
        ),
    ]
    return checks


def _check(name: str, status: str, detail: str) -> dict:
    return {"name": name, "status": status, "detail": detail}
