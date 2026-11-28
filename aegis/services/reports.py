"""Client report service.

A report is always tied to an issued assessment. Generation is deterministic:
the body carries no timestamp, so the digest of two runs over the same batch is
identical. Each run gets its own ``RP-`` code so history stays inspectable.
"""

from __future__ import annotations

import hashlib
import json

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aegis.errors import NotFound, ValidationFailure
from aegis.models import Engagement, Report, RiskAssessment
from aegis.reporting import (
    REPORT_FORMATS,
    build_report,
    normalize_sections,
    render_report,
)
from aegis.services.auth import AuthContext
from aegis.services.base import ServiceBase

MAX_TITLE = 200


class ReportService(ServiceBase):
    def __init__(self, db: Session) -> None:
        super().__init__(db)

    def generate(
        self,
        ctx: AuthContext,
        engagement_id: str,
        *,
        assessment_id: str | None = None,
        title: str | None = None,
        format: str = "html",
        sections: list[str] | None = None,
        ip: str = "",
        user_agent: str = "",
    ) -> Report:
        self.require(ctx, "report:write")
        engagement = self.db.get(Engagement, engagement_id)
        if engagement is None:
            raise NotFound("engagement not found")
        fmt = (format or "html").strip().lower()
        if fmt not in REPORT_FORMATS:
            raise ValidationFailure(
                "unsupported report format",
                details={"format": fmt, "allowed": list(REPORT_FORMATS)},
            )
        assessment = self._resolve_assessment(engagement, assessment_id)
        if assessment.status != "issued":
            raise ValidationFailure(
                "reports must reference an issued assessment",
                details={"assessment_id": assessment.id, "status": assessment.status},
            )
        clean_title = (title or "").strip()
        if len(clean_title) > MAX_TITLE:
            raise ValidationFailure(
                "report title is too long", details={"max_length": MAX_TITLE}
            )
        selected = normalize_sections(sections)
        model = build_report(
            ctx,
            self.db,
            engagement,
            assessment,
            selected,
            title=clean_title,
        )
        model["meta"]["format"] = fmt
        content = render_report(model, fmt)
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        row = Report(
            engagement_id=engagement.id,
            assessment_id=assessment.id,
            code=self._next_code(engagement.id),
            title=model["meta"]["title"],
            format=fmt,
            sections=",".join(selected),
            content=content,
            content_sha256=digest,
            model_json=json.dumps(model, ensure_ascii=False, sort_keys=True),
            generated_by=ctx.user.id,
        )
        self.db.add(row)
        self.db.flush()
        self.audit.record(
            action="report.generate",
            entity_type="report",
            entity_id=row.id,
            summary=f"生成客户报告 {row.code}（{fmt}）",
            detail={
                "engagement": engagement.code,
                "assessment": assessment.code,
                "format": fmt,
                "sections": selected,
                "sha256": digest,
            },
            actor=self.actor(ctx, ip, user_agent),
        )
        self.db.commit()
        return row

    def list(self, ctx: AuthContext, engagement_id: str) -> tuple[list[Report], int]:
        self.require(ctx, "report:read")
        if self.db.get(Engagement, engagement_id) is None:
            raise NotFound("engagement not found")
        rows = list(
            self.db.execute(
                select(Report)
                .where(Report.engagement_id == engagement_id)
                .order_by(Report.created_at.desc(), Report.code.desc())
            ).scalars()
        )
        return rows, len(rows)

    def get(self, ctx: AuthContext, report_id: str) -> Report:
        self.require(ctx, "report:read")
        row = self.db.get(Report, report_id)
        if row is None:
            raise NotFound("report not found")
        return row

    def content(self, ctx: AuthContext, report_id: str) -> Report:
        return self.get(ctx, report_id)

    def delete(
        self,
        ctx: AuthContext,
        report_id: str,
        *,
        ip: str = "",
        user_agent: str = "",
    ) -> None:
        self.require(ctx, "report:write")
        row = self.db.get(Report, report_id)
        if row is None:
            raise NotFound("report not found")
        self.audit.record(
            action="report.delete",
            entity_type="report",
            entity_id=row.id,
            summary=f"删除客户报告 {row.code}",
            detail={"engagement_id": row.engagement_id, "format": row.format},
            actor=self.actor(ctx, ip, user_agent),
        )
        self.db.delete(row)
        self.db.commit()

    def _resolve_assessment(
        self, engagement: Engagement, assessment_id: str | None
    ) -> RiskAssessment:
        if assessment_id:
            assessment = self.db.get(RiskAssessment, assessment_id)
            if assessment is None or assessment.engagement_id != engagement.id:
                raise NotFound("risk assessment not found")
            return assessment
        issued = (
            self.db.execute(
                select(RiskAssessment)
                .where(
                    RiskAssessment.engagement_id == engagement.id,
                    RiskAssessment.status == "issued",
                )
                .order_by(RiskAssessment.issued_at.desc(), RiskAssessment.code.desc())
            )
            .scalars()
            .first()
        )
        if issued is None:
            raise ValidationFailure(
                "no issued assessment for this engagement",
                details={"engagement_id": engagement.id},
            )
        return issued

    def _next_code(self, engagement_id: str) -> str:
        count = int(
            self.db.execute(
                select(func.count(Report.id)).where(
                    Report.engagement_id == engagement_id
                )
            ).scalar()
            or 0
        )
        while True:
            count += 1
            code = f"RP-{count:04d}"
            exists = self.db.execute(
                select(Report.id).where(
                    Report.engagement_id == engagement_id, Report.code == code
                )
            ).first()
            if exists is None:
                return code
