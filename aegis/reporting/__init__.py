"""Client report assembly and rendering."""

from .model import (
    REPORT_FORMATS,
    REPORT_SECTIONS,
    SECTION_LABELS,
    build_report,
    normalize_sections,
)
from .render import render_report

__all__ = [
    "REPORT_FORMATS",
    "REPORT_SECTIONS",
    "SECTION_LABELS",
    "build_report",
    "normalize_sections",
    "render_report",
]
