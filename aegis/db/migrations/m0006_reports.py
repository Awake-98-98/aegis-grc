"""Schema v6: generated client reports.

A report is a frozen rendering of one issued assessment. The body is stored so
a delivered file can be reproduced byte for byte; the model snapshot next to it
lets a later reader inspect the numbers without parsing HTML. The digest is
computed over the body and excludes the generation timestamp, which lives in
``created_at`` only.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Connection

VERSION = 6
NAME = "client reports and trend snapshots"

DDL = (
    """
    CREATE TABLE reports (
        id TEXT PRIMARY KEY,
        engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
        assessment_id TEXT REFERENCES risk_assessments(id) ON DELETE SET NULL,
        code TEXT NOT NULL,
        title TEXT NOT NULL,
        format TEXT NOT NULL,
        sections TEXT NOT NULL DEFAULT '',
        content TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        model_json TEXT NOT NULL,
        generated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
        created_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        UNIQUE (engagement_id, code),
        CHECK (format IN ('html', 'markdown', 'json'))
    )
    """,
)

INDEXES = (
    "CREATE INDEX idx_reports_engagement ON reports(engagement_id)",
    "CREATE INDEX idx_reports_assessment ON reports(assessment_id)",
    "CREATE INDEX idx_reports_created ON reports(engagement_id, created_at)",
)


def apply(connection: Connection) -> None:
    for statement in DDL:
        connection.execute(text(statement))
    for statement in INDEXES:
        connection.execute(text(statement))
