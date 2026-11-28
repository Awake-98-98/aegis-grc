"""Client report generation, API, web pages and CLI."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import text

from aegis.cli import main
from aegis.db import schema_status


def _engagement(client: TestClient, headers: dict, name: str = "报告项目") -> dict:
    client.post("/api/clients", json={"name": f"{name}客户"}, headers=headers)
    client_row = client.get("/api/clients").json()["data"][0]
    response = client.post(
        "/api/engagements",
        json={"client_id": client_row["id"], "name": name},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def _assessment(
    client: TestClient, headers: dict, engagement_id: str, title: str = "首轮评估"
) -> dict:
    asset = client.post(
        f"/api/engagements/{engagement_id}/assets",
        json={"name": f"{title}数据库", "category": "database"},
        headers=headers,
    ).json()["data"]
    threat = client.post(
        f"/api/engagements/{engagement_id}/threats",
        json={"name": f"{title}勒索软件", "category": "malicious", "actor": "external"},
        headers=headers,
    ).json()["data"]
    link = client.post(
        f"/api/assets/{asset['id']}/threats",
        json={"threat_id": threat["id"], "vulnerability": "备份未离线保存"},
        headers=headers,
    ).json()["data"]
    assessment = client.post(
        f"/api/engagements/{engagement_id}/assessments",
        json={"title": title},
        headers=headers,
    ).json()["data"]
    response = client.post(
        f"/api/assessments/{assessment['id']}/risks",
        json={
            "asset_threat_id": link["id"],
            "likelihood": 4,
            "impact": 5,
            "residual_likelihood": 2,
            "residual_impact": 3,
        },
        headers=headers,
    )
    assert response.status_code == 201, response.text
    return assessment


def _issue(client: TestClient, headers: dict, assessment_id: str) -> None:
    response = client.post(f"/api/assessments/{assessment_id}/issue", headers=headers)
    assert response.status_code == 200, response.text


def _member(client: TestClient, admin: dict, email: str, role: str) -> dict:
    response = client.post(
        "/api/users",
        headers={"Authorization": f"Bearer {admin['token']}"},
        json={
            "email": email,
            "display_name": role,
            "password": "MemberPass123",
            "role": role,
        },
    )
    assert response.status_code == 201, response.text
    login = client.post(
        "/api/auth/login", json={"email": email, "password": "MemberPass123"}
    )
    return {"Authorization": f"Bearer {login.json()['data']['token']}"}


def test_schema_v6_and_reports_table(engine) -> None:
    status = schema_status(engine)
    assert status["current"] == 6
    assert status["latest"] == 6
    with engine.connect() as connection:
        names = {
            row[0]
            for row in connection.execute(
                text("SELECT name FROM sqlite_master WHERE type='table'")
            )
        }
    assert "reports" in names


def test_report_requires_issued_batch(
    client: TestClient, admin_headers: dict
) -> None:
    engagement = _engagement(client, admin_headers)
    draft = _assessment(client, admin_headers, engagement["id"])

    response = client.post(
        f"/api/engagements/{engagement['id']}/reports",
        json={"assessment_id": draft["id"]},
        headers=admin_headers,
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "AEG-2003"

    _issue(client, admin_headers, draft["id"])
    missing = client.post(
        f"/api/engagements/{engagement['id']}/reports",
        json={"assessment_id": draft["id"]},
        headers=admin_headers,
    )
    assert missing.status_code == 201, missing.text


def test_generation_is_deterministic_and_links_latest(
    client: TestClient, admin_headers: dict
) -> None:
    engagement = _engagement(client, admin_headers, "确定性项目")
    first = _assessment(client, admin_headers, engagement["id"], "第一批")
    _issue(client, admin_headers, first["id"])
    second = _assessment(client, admin_headers, engagement["id"], "第二批")
    _issue(client, admin_headers, second["id"])

    one = client.post(
        f"/api/engagements/{engagement['id']}/reports",
        json={"format": "html"},
        headers=admin_headers,
    )
    two = client.post(
        f"/api/engagements/{engagement['id']}/reports",
        json={"format": "html"},
        headers=admin_headers,
    )
    assert one.status_code == 201, one.text
    assert two.status_code == 201, two.text
    payload_one = one.json()["data"]
    payload_two = two.json()["data"]
    assert payload_one["assessment_id"] == second["id"]
    assert payload_one["code"] == "RP-0001"
    assert payload_two["code"] == "RP-0002"
    assert payload_one["content_sha256"] == payload_two["content_sha256"]

    body_one = client.get(f"/api/reports/{payload_one['id']}/download")
    body_two = client.get(f"/api/reports/{payload_two['id']}/download")
    assert body_one.content == body_two.content
    assert body_one.headers["content-disposition"].startswith("attachment")


def test_sections_and_markdown(
    client: TestClient, admin_headers: dict
) -> None:
    engagement = _engagement(client, admin_headers, "章节项目")
    assessment = _assessment(client, admin_headers, engagement["id"])
    _issue(client, admin_headers, assessment["id"])

    response = client.post(
        f"/api/engagements/{engagement['id']}/reports",
        json={"format": "markdown", "sections": ["risks", "summary"]},
        headers=admin_headers,
    )
    assert response.status_code == 201, response.text
    payload = response.json()["data"]
    assert payload["sections"] == ["summary", "risks"]

    body = client.get(f"/api/reports/{payload['id']}/download").text
    assert body.startswith("#")
    assert "## 执行摘要" in body
    assert "## 风险热力图" in body
    assert "## 资产分级" not in body

    invalid = client.post(
        f"/api/engagements/{engagement['id']}/reports",
        json={"sections": ["unknown"]},
        headers=admin_headers,
    )
    assert invalid.status_code == 422


def test_viewer_reads_but_cannot_generate(
    client: TestClient, admin_headers: dict, bootstrap_admin: dict
) -> None:
    engagement = _engagement(client, admin_headers, "只读项目")
    assessment = _assessment(client, admin_headers, engagement["id"])
    _issue(client, admin_headers, assessment["id"])
    created = client.post(
        f"/api/engagements/{engagement['id']}/reports",
        json={},
        headers=admin_headers,
    ).json()["data"]

    viewer = _member(client, bootstrap_admin, "viewer@aegis.test", "viewer")
    listing = client.get(
        f"/api/engagements/{engagement['id']}/reports", headers=viewer
    )
    assert listing.status_code == 200
    assert listing.json()["data"][0]["code"] == created["code"]
    assert client.get(f"/api/reports/{created['id']}", headers=viewer).status_code == 200

    denied = client.post(
        f"/api/engagements/{engagement['id']}/reports",
        json={},
        headers=viewer,
    )
    assert denied.status_code == 403
    assert client.delete(f"/api/reports/{created['id']}", headers=viewer).status_code == 403

    consultant = _member(client, bootstrap_admin, "consultant@aegis.test", "consultant")
    allowed = client.post(
        f"/api/engagements/{engagement['id']}/reports",
        json={"format": "json"},
        headers=consultant,
    )
    assert allowed.status_code == 201, allowed.text


def test_web_pages_and_delete(
    client: TestClient, admin_headers: dict, bootstrap_admin: dict
) -> None:
    engagement = _engagement(client, admin_headers, "网页报告项目")
    assessment = _assessment(client, admin_headers, engagement["id"])
    _issue(client, admin_headers, assessment["id"])

    listing = client.get(f"/engagements/{engagement['id']}/reports")
    assert listing.status_code == 200
    assert "生成报告" in listing.text

    created = client.post(
        f"/engagements/{engagement['id']}/reports",
        data={
            "csrf_token": bootstrap_admin["csrf_token"],
            "assessment_id": assessment["id"],
            "title": "网页生成报告",
            "format": "html",
            "sections": ["summary", "risks"],
        },
    )
    assert created.status_code == 303
    detail_url = created.headers["location"]
    detail = client.get(detail_url)
    assert detail.status_code == 200
    assert "网页生成报告" in detail.text

    report_id = detail_url.rsplit("/", 1)[-1]
    raw = client.get(f"/reports/{report_id}/raw")
    assert raw.status_code == 200
    assert raw.headers["content-type"].startswith("text/html")
    download = client.get(f"/reports/{report_id}/download")
    assert download.status_code == 200
    assert download.headers["content-disposition"].startswith("attachment")

    deleted = client.delete(f"/api/reports/{report_id}", headers=admin_headers)
    assert deleted.status_code == 200
    assert client.get(f"/api/reports/{report_id}", headers=admin_headers).status_code == 404


def test_cli_report_writes_file(tmp_path: Path, capsys) -> None:
    home = str(tmp_path)
    assert main(["--home", home, "init"]) == 0
    assert main(["--home", home, "seed-demo"]) == 0
    capsys.readouterr()

    out = tmp_path / "report.md"
    assert (
        main(
            [
                "--home",
                home,
                "report",
                "--engagement",
                "ENG-2026-0001",
                "--format",
                "markdown",
                "--sections",
                "summary,risks",
                "--out",
                str(out),
            ]
        )
        == 0
    )
    text = out.read_text(encoding="utf-8")
    assert "## 执行摘要" in text
    assert "## 资产分级" not in text

    assert main(["--home", home, "status"]) == 0
    status_out = capsys.readouterr().out
    assert "reports:" in status_out
    assert "schema:    6/6" in status_out
