"""Dashboard aggregation queries."""

from __future__ import annotations

from datetime import date

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aegis.models import (
    AuditEvent,
    Client,
    Engagement,
    RemediationTask,
    RiskAssessment,
    RiskItem,
)
from aegis.risk.matrix import SEVERITY_ORDER, severity_for
from aegis.services.auth import AuthContext
from aegis.services.base import ServiceBase
from aegis.services.remediation import REMEDIATION_STATUSES, is_overdue
from aegis.util.time import as_iso

ACTIVE_STATUSES = ("scoping", "fieldwork", "reporting")


class DashboardService(ServiceBase):
    def __init__(self, db: Session) -> None:
        super().__init__(db)

    def summary(self, ctx: AuthContext, *, recent_limit: int = 8) -> dict:
        self.require(ctx, "dashboard:read")
        client_rows = self.db.execute(
            select(Client.status, func.count(Client.id)).group_by(Client.status)
        ).all()
        client_by_status = {status: int(count) for status, count in client_rows}
        engagement_rows = self.db.execute(
            select(Engagement.status, func.count(Engagement.id)).group_by(Engagement.status)
        ).all()
        engagement_by_status = {status: int(count) for status, count in engagement_rows}

        upcoming = list(
            self.db.execute(
                select(Engagement)
                .where(
                    Engagement.end_date.is_not(None),
                    Engagement.end_date >= date.today(),
                    Engagement.status.in_(ACTIVE_STATUSES),
                )
                .order_by(Engagement.end_date.asc())
                .limit(5)
            ).scalars()
        )
        recent_events = list(
            self.db.execute(
                select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(recent_limit)
            ).scalars()
        )
        total_clients = sum(client_by_status.values())
        total_engagements = sum(engagement_by_status.values())
        return {
            "clients": {
                "total": total_clients,
                "by_status": client_by_status,
                "active": client_by_status.get("active", 0),
            },
            "engagements": {
                "total": total_engagements,
                "by_status": engagement_by_status,
                "active": sum(engagement_by_status.get(s, 0) for s in ACTIVE_STATUSES),
            },
            "risk": self._risk_summary(),
            "remediation": self._remediation_summary(),
            "upcoming": upcoming,
            "recent_events": recent_events,
        }

    def trends(self, ctx: AuthContext, *, limit: int = 8) -> list[dict]:
        """Residual risk per issued batch, oldest first for a left-to-right chart."""
        self.require(ctx, "dashboard:read")
        assessments = list(
            self.db.execute(
                select(RiskAssessment)
                .where(RiskAssessment.status == "issued")
                .order_by(RiskAssessment.issued_at.desc(), RiskAssessment.code.desc())
                .limit(limit)
            ).scalars()
        )
        rows = []
        for assessment in assessments:
            items = list(
                self.db.execute(
                    select(RiskItem).where(RiskItem.assessment_id == assessment.id)
                ).scalars()
            )
            total = len(items)
            by_severity = {key: 0 for key in SEVERITY_ORDER}
            residual_total = 0
            for item in items:
                by_severity[item.residual_severity] = (
                    by_severity.get(item.residual_severity, 0) + 1
                )
                residual_total += item.residual_score
            rows.append(
                {
                    "code": assessment.code,
                    "title": assessment.title,
                    "issued_at": as_iso(assessment.issued_at),
                    "total": total,
                    "average_residual": (
                        round(residual_total / total, 1) if total else 0
                    ),
                    "by_severity": by_severity,
                }
            )
        rows.reverse()
        return rows

    def _risk_summary(self) -> dict:
        issued_ids = select(RiskAssessment.id).where(RiskAssessment.status == "issued")
        rows = self.db.execute(
            select(RiskItem.residual_likelihood, RiskItem.residual_impact).where(
                RiskItem.assessment_id.in_(issued_ids)
            )
        ).all()
        by_severity = {key: 0 for key in SEVERITY_ORDER}
        total = 0
        residual_total = 0
        for likelihood, impact in rows:
            score = likelihood * impact
            severity = severity_for(score)
            total += 1
            residual_total += score
            by_severity[severity] = by_severity.get(severity, 0) + 1
        batches = int(
            self.db.execute(
                select(func.count(RiskAssessment.id)).where(
                    RiskAssessment.status == "issued"
                )
            ).scalar()
            or 0
        )
        return {
            "batches": batches,
            "total": total,
            "average_residual": round(residual_total / total, 1) if total else 0,
            "by_severity": by_severity,
        }

    def _remediation_summary(self) -> dict:
        tasks = list(self.db.execute(select(RemediationTask)).scalars())
        by_status = {key: 0 for key in REMEDIATION_STATUSES}
        overdue = 0
        for task in tasks:
            by_status[task.status] = by_status.get(task.status, 0) + 1
            if is_overdue(task):
                overdue += 1
        total = len(tasks)
        return {
            "total": total,
            "by_status": by_status,
            "overdue": overdue,
            "completion_pct": round(by_status["done"] * 100 / total) if total else 0,
        }
