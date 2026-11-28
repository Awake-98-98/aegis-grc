"""Client report API.

Reports are generated from an issued assessment and stored with their rendered
body. The list and detail payloads deliberately omit that body; the download
route is the only place the bytes leave the server.
"""

from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from aegis.api.deps import client_meta, get_db, require_permission
from aegis.api.responses import ok, page_meta
from aegis.api.schemas import ReportGenerateRequest
from aegis.serializers import report_public
from aegis.services.auth import AuthContext
from aegis.services.reports import ReportService

router = APIRouter(prefix="/api", tags=["reports"])

MEDIA_TYPES = {
    "html": "text/html; charset=utf-8",
    "markdown": "text/markdown; charset=utf-8",
    "json": "application/json; charset=utf-8",
}
EXTENSIONS = {"html": "html", "markdown": "md", "json": "json"}


def _download_url(report_id: str) -> str:
    return f"/api/reports/{report_id}/download"


def _with_links(payload: dict) -> dict:
    payload["download_url"] = _download_url(payload["id"])
    return payload


@router.get("/engagements/{engagement_id}/reports")
def list_reports(
    engagement_id: str,
    ctx: AuthContext = Depends(require_permission("report:read")),
    db: Session = Depends(get_db),
) -> dict:
    rows, total = ReportService(db).list(ctx, engagement_id)
    return ok(
        [_with_links(report_public(row)) for row in rows],
        page_meta(page=1, page_size=total or 1, total=total),
    )


@router.post("/engagements/{engagement_id}/reports", status_code=201)
def generate_report(
    engagement_id: str,
    payload: ReportGenerateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("report:write")),
    db: Session = Depends(get_db),
) -> dict:
    ip, user_agent = client_meta(request)
    row = ReportService(db).generate(
        ctx,
        engagement_id,
        assessment_id=payload.assessment_id,
        title=payload.title,
        format=payload.format,
        sections=payload.sections,
        ip=ip,
        user_agent=user_agent,
    )
    return ok(_with_links(report_public(row)))


@router.get("/reports/{report_id}")
def get_report(
    report_id: str,
    ctx: AuthContext = Depends(require_permission("report:read")),
    db: Session = Depends(get_db),
) -> dict:
    row = ReportService(db).get(ctx, report_id)
    return ok(_with_links(report_public(row)))


@router.get("/reports/{report_id}/download")
def download_report(
    report_id: str,
    inline: bool = Query(default=False),
    ctx: AuthContext = Depends(require_permission("report:read")),
    db: Session = Depends(get_db),
) -> Response:
    row = ReportService(db).content(ctx, report_id)
    extension = EXTENSIONS.get(row.format, "txt")
    filename = f"{row.code}.{extension}"
    disposition = "inline" if inline else "attachment"
    headers = {
        "Content-Disposition": f"{disposition}; filename*=UTF-8''{quote(filename)}"
    }
    return Response(
        content=row.content,
        media_type=MEDIA_TYPES.get(row.format, "text/plain; charset=utf-8"),
        headers=headers,
    )


@router.delete("/reports/{report_id}")
def delete_report(
    report_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_permission("report:write")),
    db: Session = Depends(get_db),
) -> dict:
    ip, user_agent = client_meta(request)
    ReportService(db).delete(ctx, report_id, ip=ip, user_agent=user_agent)
    return ok({"deleted": True})
