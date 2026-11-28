"""Generated client report.

The body is the delivered file. ``model_json`` keeps the assembled numbers so
a reader can inspect a report without re-parsing HTML, and ``content_sha256``
lets two generations of the same issued batch be compared without diffing the
whole document.
"""

from __future__ import annotations

from sqlalchemy import ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from aegis.db.base import Base, TimestampMixin, new_id


class Report(TimestampMixin, Base):
    __tablename__ = "reports"
    __table_args__ = (
        UniqueConstraint("engagement_id", "code", name="uq_reports_code"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    engagement_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False
    )
    assessment_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("risk_assessments.id", ondelete="SET NULL"), nullable=True
    )
    code: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    format: Mapped[str] = mapped_column(String(20), nullable=False)
    sections: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    model_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    generated_by: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
