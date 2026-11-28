"""SQLite backup and restore.

A backup is always a pair: the database file plus the evidence tree. Two output
shapes are accepted so operators can pick either a single ``.db`` file with a
sibling ``.evidence`` folder, or a directory holding ``aegis.sqlite3`` and
``evidence/``.
"""

from __future__ import annotations

import re
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

from aegis.config import Settings
from aegis.errors import ValidationFailure

_TABLE_NAME = re.compile(r"^[A-Za-z0-9_]+$")


def resolve_backup_paths(target: str | Path) -> tuple[Path, Path]:
    target = Path(target).expanduser()
    if target.is_dir():
        return target / "aegis.sqlite3", target / "evidence"
    if target.suffix:
        return target, target.with_name(f"{target.name}.evidence")
    return target / "aegis.sqlite3", target / "evidence"


def table_counts(db_path: str | Path) -> dict[str, int]:
    db_path = Path(db_path)
    counts: dict[str, int] = {}
    with closing(sqlite3.connect(str(db_path))) as conn:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        for (name,) in rows:
            if not _TABLE_NAME.match(name):
                continue
            counts[name] = int(
                conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
            )
    return counts


def create_backup(settings: Settings, target: str | Path) -> dict:
    source = settings.database_path
    if source is None or not source.is_file():
        raise ValidationFailure("backup requires a file-based SQLite database")
    db_path, evidence_dir = resolve_backup_paths(target)
    if db_path.exists():
        raise ValidationFailure(
            "backup target already exists", details={"path": str(db_path)}
        )
    if evidence_dir.exists():
        raise ValidationFailure(
            "backup evidence target already exists", details={"path": str(evidence_dir)}
        )
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(source))) as src, closing(
        sqlite3.connect(str(db_path))
    ) as dst:
        src.backup(dst)
    copied = _copy_tree(settings.evidence_path, evidence_dir)
    return {
        "database": str(db_path),
        "evidence": str(evidence_dir),
        "evidence_files": copied,
        "tables": table_counts(db_path),
    }


def restore_backup(
    settings: Settings, source: str | Path, *, force: bool = False
) -> dict:
    source_db, source_evidence = resolve_backup_paths(source)
    if not source_db.is_file():
        raise ValidationFailure(
            "backup database not found", details={"path": str(source_db)}
        )
    target_db = settings.database_path
    if target_db is None:
        raise ValidationFailure("restore requires a file-based SQLite database")
    target_evidence = settings.evidence_path
    if target_evidence.exists() and not force:
        raise ValidationFailure(
            "target evidence directory exists; pass --force to overwrite",
            details={"path": str(target_evidence)},
        )
    if target_db.exists() and not force:
        raise ValidationFailure(
            "target database exists; pass --force to overwrite",
            details={"path": str(target_db)},
        )
    target_db.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("-wal", "-shm"):
        sidecar = target_db.with_name(target_db.name + suffix)
        if sidecar.exists():
            sidecar.unlink()
    shutil.copy2(source_db, target_db)

    if target_evidence.exists():
        shutil.rmtree(target_evidence)
    _copy_tree(source_evidence, target_evidence)
    return {
        "database": str(target_db),
        "evidence": str(target_evidence),
        "tables": table_counts(target_db),
    }


def _copy_tree(source: Path, target: Path) -> int:
    target.mkdir(parents=True, exist_ok=True)
    if not source.is_dir():
        return 0
    copied = 0
    for path in source.rglob("*"):
        if not path.is_file():
            continue
        destination = target / path.relative_to(source)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, destination)
        copied += 1
    return copied
