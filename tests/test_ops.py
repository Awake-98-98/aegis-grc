"""Backup, restore, export and diagnostics."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis.cli import main
from aegis.config import ConfigError, Settings
from aegis.db import create_db_engine, create_session_factory, schema_status
from aegis.db.backup import create_backup, restore_backup
from aegis.errors import ValidationFailure
from aegis.models import EvidenceFile
from aegis.services.diagnostics import run_diagnostics
from aegis.services.export import export_bundle
from aegis.storage.cas import EvidenceStore


def _settings(tmp_path: Path, name: str = "home", *, environment: str = "development") -> Settings:
    return Settings.load(
        home=tmp_path / name,
        env={"AEGIS_ENV": environment, "AEGIS_SECRET_KEY": "x" * 40},
    )


def _seed(settings: Settings) -> None:
    home = str(settings.home)
    assert main(["--home", home, "init"]) == 0
    assert main(["--home", home, "seed-demo"]) == 0
    assert (
        main(["--home", home, "report", "--engagement", "ENG-2026-0001", "--format", "json"])
        == 0
    )


def _session(settings: Settings):
    factory = create_session_factory(create_db_engine(settings))
    return factory()


def test_backup_and_restore_keep_counts_and_evidence(tmp_path: Path) -> None:
    source = _settings(tmp_path, "source")
    _seed(source)
    target = tmp_path / "backup.db"
    result = create_backup(source, target)
    assert result["database"] == str(target)
    assert result["tables"]["clients"] == 3
    assert result["tables"]["reports"] == 1
    assert result["evidence_files"] == 1
    assert (target.parent / "backup.db.evidence").is_dir()

    restored_home = _settings(tmp_path, "restored")
    restored = restore_backup(restored_home, target)
    assert restored["tables"] == result["tables"]

    engine = create_db_engine(restored_home)
    status = schema_status(engine)
    engine.dispose()
    assert status == {"current": 6, "latest": 6}

    db = _session(restored_home)
    try:
        entity = db.execute(select(EvidenceFile)).scalars().first()
        sha256 = entity.sha256
    finally:
        db.close()
    assert EvidenceStore(restored_home.evidence_path).exists(sha256)


def test_restore_requires_force_when_target_exists(tmp_path: Path) -> None:
    source = _settings(tmp_path, "source")
    _seed(source)
    target = tmp_path / "backup.db"
    create_backup(source, target)
    restored_home = _settings(tmp_path, "restored")
    restore_backup(restored_home, target)
    with pytest.raises(ValidationFailure):
        restore_backup(restored_home, target)
    assert restore_backup(restored_home, target, force=True)["tables"]["clients"] == 3


def test_backup_refuses_existing_target(tmp_path: Path) -> None:
    source = _settings(tmp_path, "source")
    _seed(source)
    target = tmp_path / "backup.db"
    create_backup(source, target)
    with pytest.raises(ValidationFailure):
        create_backup(source, target)


def test_diagnose_reports_missing_evidence(tmp_path: Path) -> None:
    settings = _settings(tmp_path, "home")
    _seed(settings)
    db = _session(settings)
    try:
        healthy = run_diagnostics(settings, db)
        assert healthy["healthy"] is True
        assert all(item["status"] == "ok" for item in healthy["checks"])

        entity = db.execute(select(EvidenceFile)).scalars().first()
        EvidenceStore(settings.evidence_path).path_for(entity.sha256).unlink()
        broken = run_diagnostics(settings, db)
    finally:
        db.close()
    assert broken["healthy"] is False
    evidence = next(item for item in broken["checks"] if item["name"] == "evidence")
    assert evidence["status"] == "fail"


def test_export_excludes_password_hash(tmp_path: Path) -> None:
    settings = _settings(tmp_path, "home")
    _seed(settings)
    out = tmp_path / "export.json"
    db = _session(settings)
    try:
        result = export_bundle(settings, db, out)
    finally:
        db.close()
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["tables"]["users"]
    assert "password_hash" not in payload["tables"]["users"][0]
    assert payload["tables"]["clients"][0]["name"]
    assert result["evidence_files"] == 1
    assert (tmp_path / "export.json.evidence").is_dir()


def test_production_short_secret_carries_error_code(tmp_path: Path) -> None:
    with pytest.raises(ConfigError) as excinfo:
        Settings.load(
            home=tmp_path / "prod",
            env={"AEGIS_ENV": "production", "AEGIS_SECRET_KEY": "too-short"},
        )
    assert "AEG-1001" in str(excinfo.value)


def test_cli_backup_restore_and_diagnose(tmp_path: Path, capsys) -> None:
    source_home = str(tmp_path / "source")
    assert main(["--home", source_home, "init"]) == 0
    assert main(["--home", source_home, "seed-demo"]) == 0
    target = tmp_path / "snapshot"
    assert main(["--home", source_home, "backup", "--out", str(target)]) == 0

    restored_home = str(tmp_path / "restored")
    assert main(["--home", restored_home, "init"]) == 0
    assert main(["--home", restored_home, "restore", "--from", str(target), "--force"]) == 0
    assert main(["--home", restored_home, "status"]) == 0
    assert "schema:    6/6" in capsys.readouterr().out
    assert main(["--home", restored_home, "diagnose"]) == 0
    assert "healthy" in capsys.readouterr().out
