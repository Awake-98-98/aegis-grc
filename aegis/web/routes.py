"""Server-rendered web console.

Forms post to HTML routes; every state-changing form carries the session's
CSRF token in a hidden field and is checked before the service call. The web
layer never re-implements business rules: it validates CSRF, calls the same
service as the API, and renders the result.
"""

from __future__ import annotations

from collections.abc import Iterator
from urllib.parse import quote

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis.api.responses import clear_session_cookie, set_session_cookie
from aegis.api.routes_reports import EXTENSIONS as REPORT_EXTENSIONS
from aegis.api.routes_reports import MEDIA_TYPES as REPORT_MEDIA_TYPES
from aegis.config import Settings
from aegis.errors import CsrfFailure, Unauthorized, ValidationFailure
from aegis.models import (
    AssetThreat,
    Engagement,
    RiskAssessment,
    RiskControlLink,
    RiskItem,
    User,
)
from aegis.security.tokens import csrf_matches
from aegis.security.validation import (
    ASSET_CATEGORIES,
    ASSET_LIFECYCLE,
    ASSET_TYPES,
    CLIENT_STATUSES,
    ENGAGEMENT_STATUSES,
    ENGAGEMENT_TYPES,
    LEVELS,
    RISK_ASSESSMENT_STATUSES,
    RISK_TREATMENTS,
)
from aegis.risk.matrix import (
    IMPACT_LABELS,
    LIKELIHOOD_LABELS,
    MATRIX_MAX,
    MATRIX_MIN,
    SEVERITY_LABELS,
    severity_for,
)
from aegis.reporting import REPORT_FORMATS, REPORT_SECTIONS, SECTION_LABELS
from aegis.serializers import audit_public
from aegis.services.asset_import import AssetImportService
from aegis.services.assets import CRITICALITY_LABELS, AssetService
from aegis.services.auth import AuthContext, AuthService
from aegis.services.clients import ClientService
from aegis.services.controls import (
    COVERAGE_LABELS,
    COVERAGE_LEVELS,
    FRAMEWORK_KIND_LABELS,
    IMPLEMENTATION_LABELS,
    IMPLEMENTATION_STATUSES,
    ControlService,
    RiskControlService,
    SoAService,
)
from aegis.services.dashboard import DashboardService
from aegis.services.engagements import ALLOWED_TRANSITIONS, EngagementService
from aegis.services.remediation import (
    ALLOWED_TRANSITIONS as REMEDIATION_TRANSITIONS,
    PRIORITY_LABELS,
    REMEDIATION_PRIORITIES,
    REMEDIATION_STATUSES,
    STATUS_LABELS as REMEDIATION_STATUS_LABELS,
    EvidenceService,
    RemediationService,
)
from aegis.services.reports import ReportService
from aegis.services.risks import (
    ASSESSMENT_STATUS_LABELS,
    DEFAULT_APPETITE,
    TREATMENT_LABELS,
    RiskAssessmentService,
    RiskService,
)
from aegis.services.stakeholders import StakeholderService
from aegis.services.threats import ThreatService
from aegis.storage.cas import EvidenceStore

router = APIRouter(tags=["web"])


# ----------------------------------------------------------------- dependencies
def get_web_db(request: Request) -> Iterator[Session]:
    db: Session = request.app.state.session_factory()
    try:
        yield db
    finally:
        db.close()


def get_web_settings(request: Request) -> Settings:
    return request.app.state.settings


def _ip(request: Request) -> tuple[str, str]:
    forwarded = request.headers.get("x-forwarded-for", "")
    ip = forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "")
    return ip[:64], request.headers.get("user-agent", "")[:255]


def _optional_ctx(request: Request, db: Session, settings: Settings) -> AuthContext | None:
    token = request.cookies.get(settings.cookie_name)
    if not token:
        return None
    return AuthService(db, settings).resolve(token, "cookie")


def _require_ctx(request: Request, db: Session, settings: Settings) -> AuthContext:
    ctx = _optional_ctx(request, db, settings)
    if ctx is None:
        raise Unauthorized("login required")
    return ctx


def _render(request: Request, template: str, ctx: AuthContext | None, *, nav: str = "", **context):
    templates = request.app.state.templates
    base = {
        "current_user": ctx.user if ctx else None,
        "csrf_token": ctx.session.csrf_token if ctx else "",
        "nav": nav,
    }
    base.update(context)
    return templates.TemplateResponse(request, template, base)


async def _form(request: Request) -> dict[str, str]:
    form = await request.form()
    return {key: str(value) for key, value in form.items()}


def _check_csrf(ctx: AuthContext, form: dict[str, str]) -> None:
    if not csrf_matches(ctx.session.csrf_token, form.get("csrf_token")):
        raise CsrfFailure("invalid or missing CSRF token")


def _active_users(db: Session) -> list[User]:
    return list(
        db.execute(select(User).where(User.is_active.is_(True)).order_by(User.display_name)).scalars()
    )


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url=url, status_code=303)


def _remediation_service(db: Session, settings: Settings) -> RemediationService:
    return RemediationService(db, EvidenceStore(settings.evidence_path))


def _evidence_service(db: Session, settings: Settings) -> EvidenceService:
    return EvidenceService(db, EvidenceStore(settings.evidence_path))


# ----------------------------------------------------------------------- public
@router.get("/setup", response_class=HTMLResponse)
def setup_page(
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _optional_ctx(request, db, settings)
    if ctx is not None:
        return _redirect("/")
    if AuthService(db, settings).has_users():
        return _redirect("/login")
    return _render(request, "setup.html", None, nav="setup")


@router.post("/setup", response_class=HTMLResponse)
async def setup_submit(
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _optional_ctx(request, db, settings)
    if AuthService(db, settings).has_users():
        return _redirect("/login")
    form = await _form(request)
    ip, user_agent = _ip(request)
    _, result = AuthService(db, settings).bootstrap(
        email=form.get("email", ""),
        display_name=form.get("display_name", ""),
        password=form.get("password", ""),
        ip=ip,
        user_agent=user_agent,
    )
    redirect = _redirect("/")
    set_session_cookie(redirect, settings, result.token)
    return redirect


@router.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _optional_ctx(request, db, settings)
    if ctx is not None:
        return _redirect("/")
    if not AuthService(db, settings).has_users():
        return _redirect("/setup")
    return _render(request, "login.html", None, nav="login")


@router.post("/login", response_class=HTMLResponse)
async def login_submit(
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    form = await _form(request)
    ip, user_agent = _ip(request)
    result = AuthService(db, settings).login(
        email=form.get("email", ""),
        password=form.get("password", ""),
        ip=ip,
        user_agent=user_agent,
    )
    redirect = _redirect("/")
    set_session_cookie(redirect, settings, result.token)
    return redirect


@router.post("/logout")
async def logout_submit(
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _optional_ctx(request, db, settings)
    if ctx:
        form = await _form(request)
        _check_csrf(ctx, form)
        ip, user_agent = _ip(request)
        AuthService(db, settings).logout(ctx, ip=ip, user_agent=user_agent)
    redirect = _redirect("/login")
    clear_session_cookie(redirect, settings)
    return redirect


# -------------------------------------------------------------------- dashboard
@router.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    service = DashboardService(db)
    summary = service.summary(ctx)
    return _render(
        request,
        "dashboard.html",
        ctx,
        nav="dashboard",
        summary=summary,
        trends=service.trends(ctx),
        client_labels=summary["clients"]["by_status"],
        engagement_labels=summary["engagements"]["by_status"],
    )


# ----------------------------------------------------------------------- clients
@router.get("/clients", response_class=HTMLResponse)
def clients_page(
    request: Request,
    q: str = "",
    status: str = "",
    page: int = 1,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    rows, total, page, page_size = ClientService(db).list(
        ctx, q=q, status=status, page=page, page_size=20
    )
    counts = ClientService(db).engagement_counts([row.id for row in rows])
    return _render(
        request,
        "clients/list.html",
        ctx,
        nav="clients",
        clients=rows,
        counts=counts,
        total=total,
        page=page,
        pages=(total + page_size - 1) // page_size,
        q=q,
        status=status,
        statuses=CLIENT_STATUSES,
    )


@router.get("/clients/new", response_class=HTMLResponse)
def client_new_page(
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    return _render(
        request,
        "clients/form.html",
        ctx,
        nav="clients",
        mode="create",
        client=None,
        statuses=CLIENT_STATUSES,
        form_action="/clients",
    )


@router.post("/clients", response_class=HTMLResponse)
async def client_create_submit(
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    client = ClientService(db).create(
        ctx,
        name=form.get("name", ""),
        code=form.get("code") or None,
        industry=form.get("industry", ""),
        contact_name=form.get("contact_name", ""),
        contact_email=form.get("contact_email", ""),
        contact_phone=form.get("contact_phone", ""),
        status=form.get("status", "prospect"),
        notes=form.get("notes", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/clients/{client.id}")


@router.get("/clients/{client_id}", response_class=HTMLResponse)
def client_detail_page(
    client_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    service = ClientService(db)
    client = service.get_for(ctx, client_id)
    engagements = EngagementService(db).list_for_client(ctx, client_id)
    timeline = [audit_public(row) for row in _entity_timeline(db, "client", client_id)]
    return _render(
        request,
        "clients/detail.html",
        ctx,
        nav="clients",
        client=client,
        engagements=engagements,
        timeline=timeline,
    )


@router.get("/clients/{client_id}/edit", response_class=HTMLResponse)
def client_edit_page(
    client_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    client = ClientService(db).get_for(ctx, client_id)
    return _render(
        request,
        "clients/form.html",
        ctx,
        nav="clients",
        mode="edit",
        client=client,
        statuses=CLIENT_STATUSES,
        form_action=f"/clients/{client.id}/edit",
    )


@router.post("/clients/{client_id}/edit", response_class=HTMLResponse)
async def client_edit_submit(
    client_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    ClientService(db).update(
        ctx,
        client_id,
        name=form.get("name", ""),
        industry=form.get("industry", ""),
        contact_name=form.get("contact_name", ""),
        contact_email=form.get("contact_email", ""),
        contact_phone=form.get("contact_phone", ""),
        status=form.get("status", "prospect"),
        notes=form.get("notes", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/clients/{client_id}")


# --------------------------------------------------------------------- engagements
@router.get("/engagements", response_class=HTMLResponse)
def engagements_page(
    request: Request,
    q: str = "",
    status: str = "",
    client_id: str = "",
    page: int = 1,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    rows, total, page, page_size = EngagementService(db).list(
        ctx, q=q, status=status, client_id=client_id, page=page, page_size=20
    )
    return _render(
        request,
        "engagements/list.html",
        ctx,
        nav="engagements",
        engagements=rows,
        total=total,
        page=page,
        pages=(total + page_size - 1) // page_size,
        q=q,
        status=status,
        client_id=client_id,
        statuses=ENGAGEMENT_STATUSES,
    )


@router.get("/engagements/new", response_class=HTMLResponse)
def engagement_new_page(
    request: Request,
    client_id: str = "",
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    clients, _, _, _ = ClientService(db).list(ctx, page_size=200)
    return _render(
        request,
        "engagements/form.html",
        ctx,
        nav="engagements",
        mode="create",
        engagement=None,
        clients=clients,
        users=_active_users(db),
        types=ENGAGEMENT_TYPES,
        selected_client_id=client_id,
        form_action="/engagements",
    )


@router.post("/engagements", response_class=HTMLResponse)
async def engagement_create_submit(
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    engagement = EngagementService(db).create(
        ctx,
        client_id=form.get("client_id", ""),
        name=form.get("name", ""),
        engagement_type=form.get("engagement_type", "risk_assessment"),
        start_date=form.get("start_date") or None,
        end_date=form.get("end_date") or None,
        lead_user_id=form.get("lead_user_id") or None,
        scope_summary=form.get("scope_summary", ""),
        objectives=form.get("objectives", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/engagements/{engagement.id}")


@router.get("/engagements/{engagement_id}", response_class=HTMLResponse)
def engagement_detail_page(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    service = EngagementService(db)
    engagement = service.get_for(ctx, engagement_id)
    stakeholders = service.stakeholders(engagement_id)
    lead = db.get(User, engagement.lead_user_id) if engagement.lead_user_id else None
    timeline = [audit_public(row) for row in _entity_timeline(db, "engagement", engagement_id)]
    return _render(
        request,
        "engagements/detail.html",
        ctx,
        nav="engagements",
        engagement=engagement,
        stakeholders=stakeholders,
        lead=lead,
        timeline=timeline,
        asset_summary=AssetService(db).summary(ctx, engagement_id),
        assessment_count=RiskAssessmentService(db).list(
            ctx, engagement_id, page_size=1
        )[1],
        next_statuses=sorted(ALLOWED_TRANSITIONS.get(engagement.status, set())),
        statuses=ENGAGEMENT_STATUSES,
        levels=LEVELS,
    )


@router.get("/engagements/{engagement_id}/edit", response_class=HTMLResponse)
def engagement_edit_page(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    engagement = EngagementService(db).get_for(ctx, engagement_id)
    clients, _, _, _ = ClientService(db).list(ctx, page_size=200)
    return _render(
        request,
        "engagements/form.html",
        ctx,
        nav="engagements",
        mode="edit",
        engagement=engagement,
        clients=clients,
        users=_active_users(db),
        types=ENGAGEMENT_TYPES,
        selected_client_id=engagement.client_id,
        form_action=f"/engagements/{engagement.id}/edit",
    )


@router.post("/engagements/{engagement_id}/edit", response_class=HTMLResponse)
async def engagement_edit_submit(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    EngagementService(db).update(
        ctx,
        engagement_id,
        name=form.get("name", ""),
        engagement_type=form.get("engagement_type", "risk_assessment"),
        start_date=form.get("start_date") or None,
        end_date=form.get("end_date") or None,
        lead_user_id=form.get("lead_user_id") or None,
        scope_summary=form.get("scope_summary", ""),
        objectives=form.get("objectives", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/engagements/{engagement_id}")


@router.post("/engagements/{engagement_id}/transition", response_class=HTMLResponse)
async def engagement_transition_submit(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    EngagementService(db).transition(
        ctx,
        engagement_id,
        form.get("status", ""),
        note=form.get("note", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/engagements/{engagement_id}")


# ------------------------------------------------------------------------ stakeholders
@router.post("/engagements/{engagement_id}/stakeholders", response_class=HTMLResponse)
async def stakeholder_create_submit(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    StakeholderService(db).create(
        ctx,
        engagement_id,
        name=form.get("name", ""),
        role_title=form.get("role_title", ""),
        organization=form.get("organization", ""),
        email=form.get("email", ""),
        influence=form.get("influence", "medium"),
        interest=form.get("interest", "medium"),
        notes=form.get("notes", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/engagements/{engagement_id}")


@router.post("/stakeholders/{stakeholder_id}/delete", response_class=HTMLResponse)
async def stakeholder_delete_submit(
    stakeholder_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    stakeholder = StakeholderService(db).get(stakeholder_id)
    engagement_id = stakeholder.engagement_id
    StakeholderService(db).delete(
        ctx, stakeholder_id, ip=ip, user_agent=user_agent
    )
    return _redirect(f"/engagements/{engagement_id}")


# ------------------------------------------------------------------- assets
@router.get("/engagements/{engagement_id}/assets", response_class=HTMLResponse)
def assets_page(
    engagement_id: str,
    request: Request,
    q: str = "",
    category: str = "",
    asset_type: str = "",
    criticality: str = "",
    page: int = 1,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    engagement = EngagementService(db).get_for(ctx, engagement_id)
    service = AssetService(db)
    rows, total, page, page_size = service.list(
        ctx,
        engagement_id,
        q=q,
        category=category,
        asset_type=asset_type,
        criticality=criticality,
        page=page,
        page_size=40,
    )
    counts = service.threat_counts([row.id for row in rows])
    pages = (total + page_size - 1) // page_size if total else 1
    return _render(
        request,
        "assets/list.html",
        ctx,
        nav="engagements",
        engagement=engagement,
        assets=rows,
        threat_counts=counts,
        summary=service.summary(ctx, engagement_id),
        total=total,
        page=page,
        pages=pages,
        q=q,
        category=category,
        asset_type=asset_type,
        criticality=criticality,
        categories=ASSET_CATEGORIES,
        types=ASSET_TYPES,
        criticalities=list(CRITICALITY_LABELS),
    )


@router.get("/engagements/{engagement_id}/assets/new", response_class=HTMLResponse)
def asset_new_page(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    engagement = EngagementService(db).get_for(ctx, engagement_id)
    return _render(
        request,
        "assets/form.html",
        ctx,
        nav="engagements",
        mode="create",
        engagement=engagement,
        asset=None,
        form_action=f"/engagements/{engagement.id}/assets",
        categories=ASSET_CATEGORIES,
        types=ASSET_TYPES,
        lifecycle=ASSET_LIFECYCLE,
    )


@router.post("/engagements/{engagement_id}/assets", response_class=HTMLResponse)
async def asset_create_submit(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    asset = AssetService(db).create(
        ctx,
        engagement_id,
        name=form.get("name", ""),
        asset_type=form.get("asset_type", "supporting"),
        category=form.get("category", "other"),
        owner=form.get("owner", ""),
        department=form.get("department", ""),
        location=form.get("location", ""),
        description=form.get("description", ""),
        confidentiality=form.get("confidentiality", "2"),
        integrity=form.get("integrity", "2"),
        availability=form.get("availability", "2"),
        lifecycle_status=form.get("lifecycle_status", "active"),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/assets/{asset.id}")


@router.post("/engagements/{engagement_id}/assets/import", response_class=HTMLResponse)
async def asset_import_submit(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await request.form()
    _check_csrf(ctx, {"csrf_token": str(form.get("csrf_token", ""))})
    upload = form.get("file")
    payload = await upload.read() if hasattr(upload, "read") else b""
    if not payload:
        raise ValidationFailure("please choose a CSV file")
    ip, user_agent = _ip(request)
    AssetImportService(db).import_bytes(
        ctx,
        engagement_id,
        payload,
        filename=getattr(upload, "filename", "") or "",
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/engagements/{engagement_id}/assets")


@router.get("/assets/{asset_id}", response_class=HTMLResponse)
def asset_detail_page(
    asset_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    service = AssetService(db)
    asset = service.get_for(ctx, asset_id)
    engagement = EngagementService(db).get_for(ctx, asset.engagement_id)
    links = service.links_for(asset.id)
    linked_ids = {link.threat_id for link in links}
    threats, _, _, _ = ThreatService(db).list(ctx, asset.engagement_id, page_size=200)
    return _render(
        request,
        "assets/detail.html",
        ctx,
        nav="engagements",
        asset=asset,
        engagement=engagement,
        links=links,
        available_threats=[row for row in threats if row.id not in linked_ids],
        levels=LEVELS,
    )


@router.get("/assets/{asset_id}/edit", response_class=HTMLResponse)
def asset_edit_page(
    asset_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    asset = AssetService(db).get_for(ctx, asset_id)
    engagement = EngagementService(db).get_for(ctx, asset.engagement_id)
    return _render(
        request,
        "assets/form.html",
        ctx,
        nav="engagements",
        mode="edit",
        engagement=engagement,
        asset=asset,
        form_action=f"/assets/{asset.id}/edit",
        categories=ASSET_CATEGORIES,
        types=ASSET_TYPES,
        lifecycle=ASSET_LIFECYCLE,
    )


@router.post("/assets/{asset_id}/edit", response_class=HTMLResponse)
async def asset_edit_submit(
    asset_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    AssetService(db).update(
        ctx,
        asset_id,
        name=form.get("name"),
        asset_type=form.get("asset_type"),
        category=form.get("category"),
        owner=form.get("owner"),
        department=form.get("department"),
        location=form.get("location"),
        description=form.get("description"),
        confidentiality=form.get("confidentiality"),
        integrity=form.get("integrity"),
        availability=form.get("availability"),
        lifecycle_status=form.get("lifecycle_status"),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/assets/{asset_id}")


@router.post("/assets/{asset_id}/delete", response_class=HTMLResponse)
async def asset_delete_submit(
    asset_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    asset = AssetService(db).get_for(ctx, asset_id)
    engagement_id = asset.engagement_id
    AssetService(db).delete(ctx, asset_id, ip=ip, user_agent=user_agent)
    return _redirect(f"/engagements/{engagement_id}/assets")


@router.post("/assets/{asset_id}/threats", response_class=HTMLResponse)
async def asset_link_threat_submit(
    asset_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    AssetService(db).link_threat(
        ctx,
        asset_id,
        threat_id=form.get("threat_id", ""),
        vulnerability=form.get("vulnerability", ""),
        exposure=form.get("exposure", "medium"),
        notes=form.get("notes", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/assets/{asset_id}")


@router.post("/asset-threats/{link_id}/delete", response_class=HTMLResponse)
async def asset_unlink_threat_submit(
    link_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    link = db.get(AssetThreat, link_id)
    asset_id = link.asset_id if link else ""
    AssetService(db).unlink_threat(ctx, link_id, ip=ip, user_agent=user_agent)
    return _redirect(f"/assets/{asset_id}")


# --------------------------------------------------------------------------- risk
@router.get("/engagements/{engagement_id}/assessments", response_class=HTMLResponse)
def assessments_page(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    engagement = EngagementService(db).get_for(ctx, engagement_id)
    service = RiskAssessmentService(db)
    rows, total, page, page_size = service.list(ctx, engagement_id, page_size=40)
    counts = service.item_counts([row.id for row in rows])
    appetite = service.appetite(ctx, engagement_id)
    return _render(
        request,
        "assessments/list.html",
        ctx,
        nav="engagements",
        engagement=engagement,
        assessments=rows,
        item_counts=counts,
        total=total,
        appetite=appetite,
        threshold=appetite.max_acceptable_score if appetite else DEFAULT_APPETITE,
        statuses=RISK_ASSESSMENT_STATUSES,
        status_labels_map=ASSESSMENT_STATUS_LABELS,
        severity_labels=SEVERITY_LABELS,
        appetite_severities={
            score: severity_for(score) for score in range(1, 26)
        },
    )


@router.post("/engagements/{engagement_id}/assessments", response_class=HTMLResponse)
async def assessment_create_submit(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    assessment = RiskAssessmentService(db).create(
        ctx,
        engagement_id,
        title=form.get("title", ""),
        assessor=form.get("assessor", ""),
        summary=form.get("summary", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/assessments/{assessment.id}")


@router.post("/engagements/{engagement_id}/risk-appetite", response_class=HTMLResponse)
async def risk_appetite_submit(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    RiskAssessmentService(db).set_appetite(
        ctx,
        engagement_id,
        max_acceptable_score=form.get("max_acceptable_score", str(DEFAULT_APPETITE)),
        statement=form.get("statement", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/engagements/{engagement_id}/assessments")


@router.get("/assessments/{assessment_id}", response_class=HTMLResponse)
def assessment_detail_page(
    assessment_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    service = RiskAssessmentService(db)
    assessment = service.get_for(ctx, assessment_id)
    engagement = EngagementService(db).get_for(ctx, assessment.engagement_id)
    items = service.items_for(assessment.id)
    appetite = service.appetite(ctx, assessment.engagement_id)
    threshold = appetite.max_acceptable_score if appetite else DEFAULT_APPETITE
    scored = {(item.asset_id, item.threat_id) for item in items}
    pairs = [
        link
        for link in AssetService(db).links_for_engagement(ctx, assessment.engagement_id)
        if (link.asset_id, link.threat_id) not in scored
    ]
    matrix_cells: dict[tuple[int, int], dict] = {}
    for item in items:
        key = (item.likelihood, item.impact)
        cell = matrix_cells.setdefault(key, {"count": 0, "severity": item.inherent_severity})
        cell["count"] += 1
    return _render(
        request,
        "assessments/detail.html",
        ctx,
        nav="engagements",
        assessment=assessment,
        engagement=engagement,
        items=items,
        summary=service.summary(ctx, assessment.id),
        appetite=appetite,
        threshold=threshold,
        pairs=pairs,
        matrix_cells=matrix_cells,
        matrix_severities={
            (level, impact): severity_for(level * impact)
            for level in range(MATRIX_MIN, MATRIX_MAX + 1)
            for impact in range(MATRIX_MIN, MATRIX_MAX + 1)
        },
        matrix_range=range(MATRIX_MAX, MATRIX_MIN - 1, -1),
        likelihood_labels=LIKELIHOOD_LABELS,
        impact_labels=IMPACT_LABELS,
        severity_labels=SEVERITY_LABELS,
        treatment_labels=TREATMENT_LABELS,
        status_labels_map=ASSESSMENT_STATUS_LABELS,
    )


@router.post("/assessments/{assessment_id}/issue", response_class=HTMLResponse)
async def assessment_issue_submit(
    assessment_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    RiskAssessmentService(db).issue(
        ctx, assessment_id, ip=ip, user_agent=user_agent
    )
    return _redirect(f"/assessments/{assessment_id}")


@router.post("/assessments/{assessment_id}/delete", response_class=HTMLResponse)
async def assessment_delete_submit(
    assessment_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    assessment = RiskAssessmentService(db).get_for(ctx, assessment_id)
    engagement_id = assessment.engagement_id
    RiskAssessmentService(db).delete(
        ctx, assessment_id, ip=ip, user_agent=user_agent
    )
    return _redirect(f"/engagements/{engagement_id}/assessments")


@router.get("/assessments/{assessment_id}/risks/new", response_class=HTMLResponse)
def risk_new_page(
    assessment_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    service = RiskAssessmentService(db)
    assessment = service.get_for(ctx, assessment_id)
    engagement = EngagementService(db).get_for(ctx, assessment.engagement_id)
    items = service.items_for(assessment.id)
    scored = {(item.asset_id, item.threat_id) for item in items}
    pairs = [
        link
        for link in AssetService(db).links_for_engagement(ctx, assessment.engagement_id)
        if (link.asset_id, link.threat_id) not in scored
    ]
    return _render(
        request,
        "assessments/form.html",
        ctx,
        nav="engagements",
        mode="create",
        assessment=assessment,
        engagement=engagement,
        item=None,
        pairs=pairs,
        form_action=f"/assessments/{assessment.id}/risks",
        treatments=RISK_TREATMENTS,
        treatment_labels=TREATMENT_LABELS,
        grades=range(MATRIX_MIN, MATRIX_MAX + 1),
        likelihood_labels=LIKELIHOOD_LABELS,
        impact_labels=IMPACT_LABELS,
    )


@router.post("/assessments/{assessment_id}/risks", response_class=HTMLResponse)
async def risk_create_submit(
    assessment_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    RiskService(db).add(
        ctx,
        assessment_id,
        asset_threat_id=form.get("asset_threat_id", ""),
        likelihood=form.get("likelihood", "3"),
        impact=form.get("impact", "3"),
        residual_likelihood=form.get("residual_likelihood") or None,
        residual_impact=form.get("residual_impact") or None,
        treatment=form.get("treatment", "mitigate"),
        rationale=form.get("rationale", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/assessments/{assessment_id}")


@router.get("/risks/{risk_id}/edit", response_class=HTMLResponse)
def risk_edit_page(
    risk_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    item = RiskService(db).get_for(ctx, risk_id)
    assessment = RiskAssessmentService(db).get_for(ctx, item.assessment_id)
    engagement = EngagementService(db).get_for(ctx, assessment.engagement_id)
    return _render(
        request,
        "assessments/form.html",
        ctx,
        nav="engagements",
        mode="edit",
        assessment=assessment,
        engagement=engagement,
        item=item,
        pairs=[],
        form_action=f"/risks/{item.id}/edit",
        treatments=RISK_TREATMENTS,
        treatment_labels=TREATMENT_LABELS,
        grades=range(MATRIX_MIN, MATRIX_MAX + 1),
        likelihood_labels=LIKELIHOOD_LABELS,
        impact_labels=IMPACT_LABELS,
    )


@router.post("/risks/{risk_id}/edit", response_class=HTMLResponse)
async def risk_edit_submit(
    risk_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    item = RiskService(db).update(
        ctx,
        risk_id,
        likelihood=form.get("likelihood"),
        impact=form.get("impact"),
        residual_likelihood=form.get("residual_likelihood"),
        residual_impact=form.get("residual_impact"),
        treatment=form.get("treatment"),
        rationale=form.get("rationale"),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/assessments/{item.assessment_id}")


@router.post("/risks/{risk_id}/delete", response_class=HTMLResponse)
async def risk_delete_submit(
    risk_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    item = RiskService(db).get_for(ctx, risk_id)
    assessment_id = item.assessment_id
    RiskService(db).delete(ctx, risk_id, ip=ip, user_agent=user_agent)
    return _redirect(f"/assessments/{assessment_id}")


@router.get("/assessments/{assessment_id}/compare", response_class=HTMLResponse)
def assessment_compare_page(
    assessment_id: str,
    request: Request,
    against: str = "",
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    service = RiskAssessmentService(db)
    assessment = service.get_for(ctx, assessment_id)
    engagement = EngagementService(db).get_for(ctx, assessment.engagement_id)
    candidates, _, _, _ = service.list(ctx, assessment.engagement_id, page_size=200)
    candidates = [row for row in candidates if row.id != assessment.id]
    result = service.compare(ctx, assessment.id, against) if against else None
    return _render(
        request,
        "assessments/compare.html",
        ctx,
        nav="engagements",
        assessment=assessment,
        engagement=engagement,
        candidates=candidates,
        against=against,
        result=result,
        severity_labels=SEVERITY_LABELS,
        treatment_labels=TREATMENT_LABELS,
    )


# ------------------------------------------------------------------------ controls
@router.get("/controls", response_class=HTMLResponse)
def controls_page(
    request: Request,
    framework_id: str = "",
    q: str = "",
    domain: str = "",
    page: int = 1,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    service = ControlService(db)
    frameworks = service.frameworks(ctx)
    if not frameworks:
        raise ValidationFailure("control catalog is empty")
    selected = frameworks[0]
    for framework in frameworks:
        if framework.id == framework_id:
            selected = framework
    counts = service.framework_counts([row.id for row in frameworks])
    rows, total, page, page_size = service.controls(
        ctx,
        selected.id,
        q=q,
        domain=domain,
        page=page,
        page_size=40,
    )
    pages = (total + page_size - 1) // page_size if total else 1
    return _render(
        request,
        "controls/list.html",
        ctx,
        nav="controls",
        frameworks=frameworks,
        framework=selected,
        counts=counts,
        controls=rows,
        domains=service.domains(ctx, selected.id),
        kinds=FRAMEWORK_KIND_LABELS,
        total=total,
        page=page,
        pages=pages,
        q=q,
        domain=domain,
    )


@router.get("/engagements/{engagement_id}/soa", response_class=HTMLResponse)
def soa_page(
    engagement_id: str,
    request: Request,
    framework_id: str = "",
    q: str = "",
    domain: str = "",
    status: str = "",
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    engagement = EngagementService(db).get_for(ctx, engagement_id)
    catalog = ControlService(db)
    frameworks = catalog.frameworks(ctx)
    if not frameworks:
        raise ValidationFailure("control catalog is empty")
    selected = frameworks[0]
    for framework in frameworks:
        if framework.id == framework_id:
            selected = framework
    service = SoAService(db)
    entries = service.entries(
        ctx,
        engagement.id,
        selected.id,
        q=q,
        domain=domain,
        status=status,
    )
    return _render(
        request,
        "controls/soa.html",
        ctx,
        nav="engagements",
        engagement=engagement,
        frameworks=frameworks,
        framework=selected,
        entries=entries,
        summary=service.summary(ctx, engagement.id, selected.id),
        domains=catalog.domains(ctx, selected.id),
        statuses=IMPLEMENTATION_STATUSES,
        implementation_labels=IMPLEMENTATION_LABELS,
        kinds=FRAMEWORK_KIND_LABELS,
        q=q,
        domain=domain,
        status=status,
    )


@router.post("/engagements/{engagement_id}/soa/generate", response_class=HTMLResponse)
async def soa_generate_submit(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    framework_id = form.get("framework_id", "")
    SoAService(db).generate(
        ctx,
        engagement_id,
        framework_id,
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/engagements/{engagement_id}/soa?framework_id={framework_id}")


@router.post("/soa/{entry_id}/edit", response_class=HTMLResponse)
async def soa_edit_submit(
    entry_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    service = SoAService(db)
    entry = service.entry(ctx, entry_id)
    engagement_id = entry.engagement_id
    framework_id = entry.control.framework_id
    service.update(
        ctx,
        entry_id,
        applicable=form.get("applicable") == "on",
        implementation_status=form.get("implementation_status", "not_started"),
        justification=form.get("justification", ""),
        owner=form.get("owner", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/engagements/{engagement_id}/soa?framework_id={framework_id}")


@router.get("/assessments/{assessment_id}/coverage", response_class=HTMLResponse)
def assessment_coverage_page(
    assessment_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    result = RiskControlService(db).coverage(ctx, assessment_id)
    assessment = result["assessment"]
    engagement = EngagementService(db).get_for(ctx, assessment.engagement_id)
    catalog = ControlService(db)
    control_groups = [
        (framework, catalog.all_controls(ctx, framework.id))
        for framework in catalog.frameworks(ctx)
    ]
    return _render(
        request,
        "assessments/coverage.html",
        ctx,
        nav="engagements",
        assessment=assessment,
        engagement=engagement,
        rows=result["rows"],
        summary=result["summary"],
        control_groups=control_groups,
        assessment_status_labels=ASSESSMENT_STATUS_LABELS,
        coverage_labels=COVERAGE_LABELS,
        coverage_levels=COVERAGE_LEVELS,
        severity_labels=SEVERITY_LABELS,
        treatment_labels=TREATMENT_LABELS,
    )


@router.post("/risks/{risk_id}/controls", response_class=HTMLResponse)
async def risk_control_link_submit(
    risk_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    item = RiskService(db).get_for(ctx, risk_id)
    RiskControlService(db).link(
        ctx,
        risk_id,
        control_id=form.get("control_id", ""),
        coverage=form.get("coverage", "partial"),
        notes=form.get("notes", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/assessments/{item.assessment_id}/coverage")


@router.post("/assessments/{assessment_id}/controls", response_class=HTMLResponse)
async def assessment_control_link_submit(
    assessment_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    RiskControlService(db).link(
        ctx,
        form.get("risk_id", ""),
        control_id=form.get("control_id", ""),
        coverage=form.get("coverage", "partial"),
        notes=form.get("notes", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/assessments/{assessment_id}/coverage")


@router.post("/risk-controls/{link_id}/delete", response_class=HTMLResponse)
async def risk_control_unlink_submit(
    link_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    link = db.get(RiskControlLink, link_id)
    assessment_id = ""
    if link is not None:
        item = db.get(RiskItem, link.risk_item_id)
        assessment_id = item.assessment_id if item else ""
    RiskControlService(db).unlink(ctx, link_id, ip=ip, user_agent=user_agent)
    if assessment_id:
        return _redirect(f"/assessments/{assessment_id}/coverage")
    return _redirect("/engagements")


# ----------------------------------------------------------------------- remediation
@router.get("/remediation", response_class=HTMLResponse)
def remediation_page(
    request: Request,
    status: str = "",
    priority: str = "",
    overdue: bool = False,
    q: str = "",
    page: int = 1,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    service = _remediation_service(db, settings)
    rows, total, page, page_size = service.list_all(
        ctx,
        status=status,
        priority=priority,
        overdue=overdue,
        q=q,
        page=page,
        page_size=30,
    )
    counts = _evidence_service(db, settings).counts_for_tasks([row.id for row in rows])
    engagements = {
        row.id: row for row in db.execute(select(Engagement)).scalars()
    }
    pages = (total + page_size - 1) // page_size if total else 1
    return _render(
        request,
        "remediation/list.html",
        ctx,
        nav="remediation",
        tasks=rows,
        engagement=None,
        engagements=engagements,
        evidence_counts=counts,
        summary=service.summary(ctx),
        statuses=REMEDIATION_STATUSES,
        priorities=REMEDIATION_PRIORITIES,
        status_labels=REMEDIATION_STATUS_LABELS,
        priority_labels=PRIORITY_LABELS,
        status=status,
        priority=priority,
        overdue=overdue,
        q=q,
        total=total,
        page=page,
        pages=pages,
    )


@router.get("/engagements/{engagement_id}/remediation", response_class=HTMLResponse)
def engagement_remediation_page(
    engagement_id: str,
    request: Request,
    status: str = "",
    priority: str = "",
    overdue: bool = False,
    page: int = 1,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    engagement = EngagementService(db).get_for(ctx, engagement_id)
    service = _remediation_service(db, settings)
    rows, total, page, page_size = service.list(
        ctx,
        engagement.id,
        status=status,
        priority=priority,
        overdue=overdue,
        page=page,
        page_size=30,
    )
    counts = _evidence_service(db, settings).counts_for_tasks([row.id for row in rows])
    pages = (total + page_size - 1) // page_size if total else 1
    return _render(
        request,
        "remediation/list.html",
        ctx,
        nav="engagements",
        tasks=rows,
        engagement=engagement,
        engagements={engagement.id: engagement},
        evidence_counts=counts,
        summary=service.summary(ctx, engagement.id),
        statuses=REMEDIATION_STATUSES,
        priorities=REMEDIATION_PRIORITIES,
        status_labels=REMEDIATION_STATUS_LABELS,
        priority_labels=PRIORITY_LABELS,
        status=status,
        priority=priority,
        overdue=overdue,
        q="",
        total=total,
        page=page,
        pages=pages,
    )


@router.get("/remediation/{task_id}", response_class=HTMLResponse)
def remediation_detail_page(
    task_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    service = _remediation_service(db, settings)
    task = service.get_for(ctx, task_id)
    engagement = EngagementService(db).get_for(ctx, task.engagement_id)
    return _render(
        request,
        "remediation/detail.html",
        ctx,
        nav="remediation",
        task=task,
        engagement=engagement,
        evidence=_evidence_service(db, settings).list(ctx, task.id),
        next_statuses=sorted(REMEDIATION_TRANSITIONS.get(task.status, set())),
        status_labels=REMEDIATION_STATUS_LABELS,
        priority_labels=PRIORITY_LABELS,
        priorities=REMEDIATION_PRIORITIES,
    )


@router.post("/engagements/{engagement_id}/remediation", response_class=HTMLResponse)
async def remediation_create_submit(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    task = _remediation_service(db, settings).create(
        ctx,
        engagement_id,
        title=form.get("title", ""),
        description=form.get("description", ""),
        priority=form.get("priority", "medium"),
        owner=form.get("owner", ""),
        due_date=form.get("due_date", ""),
        notes=form.get("notes", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/remediation/{task.id}")


@router.post("/risks/{risk_id}/remediation", response_class=HTMLResponse)
async def remediation_from_risk_submit(
    risk_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    task = _remediation_service(db, settings).create_from_risk(
        ctx,
        risk_id,
        owner=form.get("owner", ""),
        due_date=form.get("due_date", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/remediation/{task.id}")


@router.post("/remediation/{task_id}/edit", response_class=HTMLResponse)
async def remediation_edit_submit(
    task_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    _remediation_service(db, settings).update(
        ctx,
        task_id,
        title=form.get("title", ""),
        description=form.get("description", ""),
        priority=form.get("priority", "medium"),
        owner=form.get("owner", ""),
        due_date=form.get("due_date", ""),
        notes=form.get("notes", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/remediation/{task_id}")


@router.post("/remediation/{task_id}/transition", response_class=HTMLResponse)
async def remediation_transition_submit(
    task_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    _remediation_service(db, settings).transition(
        ctx,
        task_id,
        form.get("status", ""),
        note=form.get("note", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/remediation/{task_id}")


@router.post("/remediation/{task_id}/delete", response_class=HTMLResponse)
async def remediation_delete_submit(
    task_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    task = _remediation_service(db, settings).get_for(ctx, task_id)
    engagement_id = task.engagement_id
    _remediation_service(db, settings).delete(
        ctx, task_id, ip=ip, user_agent=user_agent
    )
    return _redirect(f"/engagements/{engagement_id}/remediation")


@router.post("/remediation/{task_id}/evidence", response_class=HTMLResponse)
async def remediation_evidence_submit(
    task_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await request.form()
    _check_csrf(ctx, {key: str(value) for key, value in form.items()})
    upload = form.get("file")
    if upload is None or isinstance(upload, str):
        raise ValidationFailure("evidence file is required")
    ip, user_agent = _ip(request)
    _evidence_service(db, settings).attach(
        ctx,
        task_id,
        filename=upload.filename or "",
        data=await upload.read(),
        content_type=upload.content_type or "",
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/remediation/{task_id}")


@router.post("/evidence/{evidence_id}/delete", response_class=HTMLResponse)
async def evidence_delete_submit(
    evidence_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    service = _evidence_service(db, settings)
    row = service.get(ctx, evidence_id)
    task_id = row.remediation_task_id
    service.delete(ctx, evidence_id, ip=ip, user_agent=user_agent)
    return _redirect(f"/remediation/{task_id}")


@router.get("/evidence/{evidence_id}/download")
def evidence_download(
    evidence_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    row, data = _evidence_service(db, settings).download(ctx, evidence_id)
    headers = {
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(row.filename)}"
    }
    return Response(
        content=data,
        media_type=row.content_type or "application/octet-stream",
        headers=headers,
    )


# ------------------------------------------------------------------------ reports
@router.get("/engagements/{engagement_id}/reports", response_class=HTMLResponse)
def engagement_reports_page(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    engagement = EngagementService(db).get_for(ctx, engagement_id)
    rows, _ = ReportService(db).list(ctx, engagement.id)
    assessments, _, _, _ = RiskAssessmentService(db).list(
        ctx, engagement.id, page_size=200
    )
    return _render(
        request,
        "reports/list.html",
        ctx,
        nav="engagements",
        engagement=engagement,
        reports=rows,
        assessments=[row for row in assessments if row.status == "issued"],
        formats=REPORT_FORMATS,
        sections=REPORT_SECTIONS,
        section_labels=SECTION_LABELS,
    )


@router.post("/engagements/{engagement_id}/reports", response_class=HTMLResponse)
async def report_generate_submit(
    engagement_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    raw = await request.form()
    form = {key: str(value) for key, value in raw.items()}
    _check_csrf(ctx, form)
    engagement = EngagementService(db).get_for(ctx, engagement_id)
    ip, user_agent = _ip(request)
    report = ReportService(db).generate(
        ctx,
        engagement.id,
        assessment_id=form.get("assessment_id") or None,
        title=form.get("title", ""),
        format=form.get("format", "html"),
        sections=[str(item) for item in raw.getlist("sections")],
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect(f"/reports/{report.id}")


@router.get("/reports/{report_id}", response_class=HTMLResponse)
def report_detail_page(
    report_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    report = ReportService(db).get(ctx, report_id)
    engagement = EngagementService(db).get_for(ctx, report.engagement_id)
    generator = db.get(User, report.generated_by) if report.generated_by else None
    assessment = (
        db.get(RiskAssessment, report.assessment_id) if report.assessment_id else None
    )
    return _render(
        request,
        "reports/detail.html",
        ctx,
        nav="engagements",
        report=report,
        engagement=engagement,
        generator=generator,
        assessment=assessment,
        sections=[item for item in report.sections.split(",") if item],
        section_labels=SECTION_LABELS,
    )


@router.get("/reports/{report_id}/raw")
def report_raw(
    report_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    report = ReportService(db).content(ctx, report_id)
    extension = REPORT_EXTENSIONS.get(report.format, "txt")
    filename = quote(f"{report.code}.{extension}")
    return Response(
        content=report.content,
        media_type=REPORT_MEDIA_TYPES.get(report.format, "text/plain; charset=utf-8"),
        headers={"Content-Disposition": f"inline; filename*=UTF-8''{filename}"},
    )


@router.get("/reports/{report_id}/download")
def report_download(
    report_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    report = ReportService(db).content(ctx, report_id)
    extension = REPORT_EXTENSIONS.get(report.format, "txt")
    filename = quote(f"{report.code}.{extension}")
    return Response(
        content=report.content,
        media_type=REPORT_MEDIA_TYPES.get(report.format, "text/plain; charset=utf-8"),
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{filename}"},
    )


# ---------------------------------------------------------------------------- audit
@router.get("/audit", response_class=HTMLResponse)
def audit_page(
    request: Request,
    entity_type: str = "",
    action: str = "",
    page: int = 1,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    from aegis.services.audit import AuditService

    page_size = 30
    rows, total = AuditService(db).list_events(
        entity_type=entity_type or None,
        action=action or None,
        limit=page_size,
        offset=(page - 1) * page_size,
    )
    return _render(
        request,
        "audit.html",
        ctx,
        nav="audit",
        events=[audit_public(row) for row in rows],
        total=total,
        page=page,
        pages=(total + page_size - 1) // page_size,
        entity_type=entity_type,
        action=action,
    )


# ----------------------------------------------------------------------------- users
@router.get("/users", response_class=HTMLResponse)
def users_page(
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    service = AuthService(db, settings)
    if ctx.user.role != "admin":
        from aegis.errors import Forbidden

        raise Forbidden("administrator role required")
    users = service.list_users()
    return _render(request, "users.html", ctx, nav="users", users=users)


@router.post("/users", response_class=HTMLResponse)
async def user_create_submit(
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    if ctx.user.role != "admin":
        from aegis.errors import Forbidden

        raise Forbidden("administrator role required")
    AuthService(db, settings).create_user(
        ctx,
        email=form.get("email", ""),
        display_name=form.get("display_name", ""),
        password=form.get("password", ""),
        role=form.get("role", "consultant"),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect("/users")


@router.post("/users/{user_id}/update", response_class=HTMLResponse)
async def user_update_submit(
    user_id: str,
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    if ctx.user.role != "admin":
        from aegis.errors import Forbidden

        raise Forbidden("administrator role required")
    AuthService(db, settings).update_user(
        ctx,
        user_id,
        display_name=form.get("display_name"),
        role=form.get("role"),
        is_active=form.get("is_active") == "1" if "is_active" in form else None,
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect("/users")


# --------------------------------------------------------------------------- account
@router.get("/account", response_class=HTMLResponse)
def account_page(
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    return _render(request, "account.html", ctx, nav="account")


@router.post("/account/password", response_class=HTMLResponse)
async def account_password_submit(
    request: Request,
    db: Session = Depends(get_web_db),
    settings: Settings = Depends(get_web_settings),
):
    ctx = _require_ctx(request, db, settings)
    form = await _form(request)
    _check_csrf(ctx, form)
    ip, user_agent = _ip(request)
    AuthService(db, settings).change_password(
        ctx,
        current_password=form.get("current_password", ""),
        new_password=form.get("new_password", ""),
        ip=ip,
        user_agent=user_agent,
    )
    return _redirect("/account")


def _entity_timeline(db: Session, entity_type: str, entity_id: str):
    from aegis.services.audit import AuditService

    return AuditService(db).entity_timeline(entity_type, entity_id)
