"""Assemble the report model from an issued assessment.

The model is plain data and contains no generation timestamp: the cover shows
when the assessment was issued, not when the document was rendered. That is
what makes two generations of the same batch comparable by digest.
"""

from __future__ import annotations

from datetime import date, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aegis.errors import ValidationFailure
from aegis.models import (
    Asset,
    AssetThreat,
    Engagement,
    EvidenceFile,
    RemediationTask,
    RiskAssessment,
    RiskItem,
    Threat,
    User,
)
from aegis.risk.matrix import MATRIX_MAX, MATRIX_MIN, SEVERITY_LABELS, SEVERITY_ORDER
from aegis.services.auth import AuthContext
from aegis.services.controls import ControlService, RiskControlService, SoAService
from aegis.services.remediation import (
    DUE_SOON_DAYS,
    PRIORITY_LABELS,
    REMEDIATION_PRIORITIES,
    REMEDIATION_STATUSES,
    STATUS_LABELS,
    TERMINAL_STATUSES,
    is_overdue,
)
from aegis.services.risks import TREATMENT_LABELS, RiskAssessmentService
from aegis.util.time import as_date_iso, as_iso

REPORT_FORMATS = ("html", "markdown", "json")

REPORT_SECTIONS = (
    "cover",
    "summary",
    "assets",
    "risks",
    "controls",
    "remediation",
    "evidence",
    "trend",
)

SECTION_LABELS = {
    "cover": "封面",
    "summary": "执行摘要",
    "assets": "资产分级",
    "risks": "风险热力图",
    "controls": "控制覆盖",
    "remediation": "整改统计",
    "evidence": "证据摘要",
    "trend": "趋势",
}


def normalize_sections(sections: list[str] | tuple[str, ...] | None) -> list[str]:
    if not sections:
        return list(REPORT_SECTIONS)
    requested = {str(item).strip() for item in sections if str(item).strip()}
    unknown = sorted(requested.difference(REPORT_SECTIONS))
    if unknown:
        raise ValidationFailure(
            "unknown report section",
            details={"sections": unknown, "allowed": list(REPORT_SECTIONS)},
        )
    return [name for name in REPORT_SECTIONS if name in requested]


def _count_by(rows: list, attribute: str, order: tuple[str, ...] = ()) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        key = getattr(row, attribute)
        counts[key] = counts.get(key, 0) + 1
    if order:
        return {key: counts.get(key, 0) for key in order}
    return dict(sorted(counts.items(), key=lambda item: item[0]))


def _matrix(items: list[RiskItem], likelihood: str, impact: str) -> dict:
    cells: dict[tuple[int, int], int] = {}
    for item in items:
        key = (getattr(item, likelihood), getattr(item, impact))
        cells[key] = cells.get(key, 0) + 1
    rows = []
    for level in range(MATRIX_MAX, MATRIX_MIN - 1, -1):
        rows.append(
            {
                "likelihood": level,
                "impacts": [
                    cells.get((level, value), 0)
                    for value in range(MATRIX_MIN, MATRIX_MAX + 1)
                ],
            }
        )
    return {
        "min": MATRIX_MIN,
        "max": MATRIX_MAX,
        "rows": rows,
        "max_cell": max(cells.values()) if cells else 0,
    }


def _asset_section(db: Session, engagement_id: str) -> dict:
    assets = list(
        db.execute(select(Asset).where(Asset.engagement_id == engagement_id)).scalars()
    )
    threat_total = int(
        db.execute(
            select(func.count(Threat.id)).where(Threat.engagement_id == engagement_id)
        ).scalar()
        or 0
    )
    link_total = int(
        db.execute(
            select(func.count(AssetThreat.id)).where(
                AssetThreat.asset_id.in_([asset.id for asset in assets])
            )
        ).scalar()
        or 0
    ) if assets else 0
    return {
        "total": len(assets),
        "threats": threat_total,
        "links": link_total,
        "by_criticality": _count_by(assets, "criticality", ("critical", "high", "medium", "low")),
        "by_category": _count_by(assets, "category"),
        "by_type": _count_by(assets, "asset_type"),
    }


def _risk_section(ctx: AuthContext, db: Session, assessment: RiskAssessment) -> dict:
    service = RiskAssessmentService(db)
    stats = service.summary(ctx, assessment.id)
    items = service.items_for(assessment.id)
    ordered = sorted(
        items,
        key=lambda item: (-item.residual_score, item.asset_code, item.threat_code),
    )
    top = [
        {
            "asset_code": item.asset_code,
            "asset_name": item.asset_name,
            "threat_code": item.threat_code,
            "threat_name": item.threat_name,
            "inherent_score": item.inherent_score,
            "residual_score": item.residual_score,
            "residual_severity": item.residual_severity,
            "residual_severity_label": SEVERITY_LABELS.get(
                item.residual_severity, item.residual_severity
            ),
            "treatment": item.treatment,
            "treatment_label": TREATMENT_LABELS.get(item.treatment, item.treatment),
        }
        for item in ordered[:10]
    ]
    return {
        **stats,
        "by_severity_labels": {
            key: SEVERITY_LABELS.get(key, key) for key in SEVERITY_ORDER
        },
        "matrix_inherent": _matrix(items, "likelihood", "impact"),
        "matrix_residual": _matrix(
            items, "residual_likelihood", "residual_impact"
        ),
        "top": top,
    }


def _control_section(
    ctx: AuthContext, db: Session, engagement: Engagement, assessment: RiskAssessment
) -> dict:
    frameworks = ControlService(db).frameworks(ctx)
    soa_service = SoAService(db)
    rows = []
    for framework in frameworks:
        summary = soa_service.summary(ctx, engagement.id, framework.id)
        if summary["generated"] == 0:
            continue
        rows.append(
            {
                **summary,
                "framework_name": framework.name,
                "framework_version": framework.version,
            }
        )
    coverage = RiskControlService(db).coverage(ctx, assessment.id)["summary"]
    return {
        "soa": rows,
        "risk_coverage": coverage,
    }


def _remediation_section(
    db: Session, engagement_id: str, as_of: date
) -> dict:
    tasks = list(
        db.execute(
            select(RemediationTask)
            .where(RemediationTask.engagement_id == engagement_id)
            .order_by(RemediationTask.code.asc())
        ).scalars()
    )
    by_status = {key: 0 for key in REMEDIATION_STATUSES}
    by_priority = {key: 0 for key in REMEDIATION_PRIORITIES}
    overdue = 0
    due_soon = 0
    horizon = as_of + timedelta(days=DUE_SOON_DAYS)
    for task in tasks:
        by_status[task.status] = by_status.get(task.status, 0) + 1
        by_priority[task.priority] = by_priority.get(task.priority, 0) + 1
        if is_overdue(task, as_of):
            overdue += 1
        elif (
            task.due_date is not None
            and task.status not in TERMINAL_STATUSES
            and task.due_date <= horizon
        ):
            due_soon += 1
    total = len(tasks)
    rows = [
        {
            "code": task.code,
            "title": task.title,
            "status": task.status,
            "status_label": STATUS_LABELS.get(task.status, task.status),
            "priority": task.priority,
            "priority_label": PRIORITY_LABELS.get(task.priority, task.priority),
            "owner": task.owner,
            "due_date": as_date_iso(task.due_date),
            "completed_at": as_iso(task.completed_at),
            "overdue": is_overdue(task, as_of),
            "evidence_count": len(task.evidence),
        }
        for task in tasks
    ]
    return {
        "total": total,
        "by_status": by_status,
        "by_priority": by_priority,
        "overdue": overdue,
        "due_soon": due_soon,
        "completion_pct": round(by_status["done"] * 100 / total) if total else 0,
        "as_of": as_of.isoformat(),
        "tasks": rows,
    }


def _evidence_section(db: Session, engagement_id: str) -> dict:
    rows = list(
        db.execute(
            select(EvidenceFile)
            .where(EvidenceFile.engagement_id == engagement_id)
            .order_by(EvidenceFile.created_at.asc(), EvidenceFile.filename.asc())
        ).scalars()
    )
    items = [
        {
            "id": row.id,
            "filename": row.filename,
            "content_type": row.content_type,
            "size_bytes": row.size_bytes,
            "sha256": row.sha256,
            "sha256_short": row.sha256[:12],
            "task_code": row.task.code if row.task else "",
            "uploaded_at": as_iso(row.created_at),
            "download_url": f"/api/evidence/{row.id}/download",
        }
        for row in rows
    ]
    return {
        "total": len(items),
        "total_bytes": sum(item["size_bytes"] for item in items),
        "items": items,
    }


def _trend_section(ctx: AuthContext, db: Session, engagement_id: str) -> dict:
    service = RiskAssessmentService(db)
    assessments = list(
        db.execute(
            select(RiskAssessment)
            .where(
                RiskAssessment.engagement_id == engagement_id,
                RiskAssessment.status == "issued",
            )
            .order_by(RiskAssessment.issued_at.asc(), RiskAssessment.code.asc())
        ).scalars()
    )
    points = []
    for assessment in assessments:
        stats = service.summary(ctx, assessment.id)
        points.append(
            {
                "code": assessment.code,
                "title": assessment.title,
                "issued_at": as_iso(assessment.issued_at),
                "total": stats["total"],
                "average_residual": stats["average_residual"],
                "by_severity": stats["by_severity"],
            }
        )
    return {"points": points}


def build_report(
    ctx: AuthContext,
    db: Session,
    engagement: Engagement,
    assessment: RiskAssessment,
    sections: list[str] | None = None,
    *,
    title: str = "",
) -> dict:
    selected = normalize_sections(sections)
    client = engagement.client
    lead = db.get(User, engagement.lead_user_id) if engagement.lead_user_id else None
    as_of = (
        assessment.issued_at.date()
        if assessment.issued_at is not None
        else assessment.created_at.date()
    )
    assets = _asset_section(db, engagement.id)
    risks = _risk_section(ctx, db, assessment)
    controls = _control_section(ctx, db, engagement, assessment)
    remediation = _remediation_section(db, engagement.id, as_of)
    evidence = _evidence_section(db, engagement.id)
    trend = _trend_section(ctx, db, engagement.id)
    report_title = title or f"{engagement.name} 安全风险评估报告（{assessment.code}）"

    model = {
        "meta": {
            "engagement_id": engagement.id,
            "engagement_code": engagement.code,
            "engagement_name": engagement.name,
            "client_id": engagement.client_id,
            "client_name": client.name if client else "",
            "client_code": client.code if client else "",
            "assessment_id": assessment.id,
            "assessment_code": assessment.code,
            "assessment_title": assessment.title,
            "title": report_title,
            "sections": selected,
        },
        "cover": {
            "title": report_title,
            "client_name": client.name if client else "",
            "client_code": client.code if client else "",
            "engagement_code": engagement.code,
            "engagement_name": engagement.name,
            "engagement_type": engagement.engagement_type,
            "assessment_code": assessment.code,
            "assessment_title": assessment.title,
            "issued_at": as_iso(assessment.issued_at),
            "assessor": assessment.assessor,
            "lead": lead.display_name if lead else "",
            "scope_summary": engagement.scope_summary,
            "objectives": engagement.objectives,
        },
        "summary": {
            "assets": assets["total"],
            "threats": assets["threats"],
            "asset_threats": assets["links"],
            "risks": risks["total"],
            "risk_average_inherent": risks["average_inherent"],
            "risk_average_residual": risks["average_residual"],
            "above_appetite": risks["above_appetite"],
            "appetite_threshold": risks["appetite_threshold"],
            "risk_by_severity": risks["by_severity"],
            "risk_coverage_pct": controls["risk_coverage"]["coverage_pct"],
            "soa_frameworks": len(controls["soa"]),
            "remediation_total": remediation["total"],
            "remediation_completion_pct": remediation["completion_pct"],
            "remediation_overdue": remediation["overdue"],
            "evidence_total": evidence["total"],
            "evidence_bytes": evidence["total_bytes"],
            "as_of": as_of.isoformat(),
        },
        "assets": assets,
        "risks": risks,
        "controls": controls,
        "remediation": remediation,
        "evidence": evidence,
        "trend": trend,
    }
    return {
        "meta": model["meta"],
        **{key: model[key] for key in REPORT_SECTIONS if key in selected},
    }