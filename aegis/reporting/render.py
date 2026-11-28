"""Render the report model as HTML, Markdown or JSON.

The renderers are pure functions of the model. Nothing reads the clock or the
database, so the same issued batch always produces the same bytes.
"""

from __future__ import annotations

import html
import json

from aegis.errors import ValidationFailure
from aegis.reporting.model import REPORT_FORMATS
from aegis.risk.matrix import IMPACT_LABELS, LIKELIHOOD_LABELS, SEVERITY_LABELS, SEVERITY_ORDER

_CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; background: #f4f6f9; color: #1c2430;
  font-family: "Segoe UI", "Microsoft YaHei", system-ui, sans-serif; }
main.report { max-width: 980px; margin: 0 auto; padding: 40px 32px 64px; background: #fff; }
.cover { border-bottom: 4px solid #1f4e79; padding-bottom: 24px; margin-bottom: 28px; }
.eyebrow { margin: 0 0 8px; color: #1f4e79; font-size: 13px; letter-spacing: 2px; }
h1 { margin: 0 0 8px; font-size: 30px; line-height: 1.3; }
.lead { margin: 0 0 20px; color: #52606d; font-size: 16px; }
h2 { margin: 34px 0 14px; padding-bottom: 6px; border-bottom: 1px solid #dbe2ea; font-size: 20px; }
h3 { margin: 22px 0 10px; font-size: 15px; color: #34495e; }
.facts { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 6px 24px; margin: 0; }
.facts div { display: flex; gap: 10px; font-size: 13px; }
.facts dt { color: #7b8794; min-width: 72px; }
.facts dd { margin: 0; }
.stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin: 14px 0 18px; }
.stat { border: 1px solid #dbe2ea; border-radius: 6px; padding: 10px 12px; }
.stat span { display: block; color: #7b8794; font-size: 12px; }
.stat strong { display: block; margin-top: 4px; font-size: 20px; }
.bars { margin: 8px 0 16px; }
.bar-row { display: grid; grid-template-columns: 120px 1fr 48px; gap: 10px; align-items: center;
  font-size: 13px; margin-bottom: 6px; }
.bar { height: 10px; background: #eef2f6; border-radius: 999px; overflow: hidden; }
.bar i { display: block; height: 100%; background: #2f6fa8; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 16px; font-size: 13px; }
th, td { border: 1px solid #dbe2ea; padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: #f2f5f9; font-weight: 600; }
td.num, th.num { text-align: right; }
.matrix td { text-align: center; min-width: 52px; }
.matrix td.hot { background: #f7d9d9; }
.matrix td.warm { background: #fbeccf; }
.note { color: #52606d; font-size: 13px; line-height: 1.7; }
.muted { color: #7b8794; }
.empty { color: #7b8794; font-size: 13px; }
footer { margin-top: 40px; padding-top: 14px; border-top: 1px solid #dbe2ea; color: #7b8794; font-size: 12px; }
@media print { body { background: #fff; } main.report { padding: 0; } }
"""


def _text(value: object, default: str = "-") -> str:
    if value is None or value == "":
        return default
    return str(value)


def _display_time(value: object) -> str:
    text = _text(value)
    return text.replace("T", " ").replace("Z", " UTC")


def _bars(counts: dict[str, int], labels: dict[str, str] | None = None) -> str:
    total = sum(counts.values())
    labels = labels or {}
    rows = []
    for key, count in counts.items():
        width = round(count * 100 / total) if total else 0
        rows.append(
            '<div class="bar-row">'
            f"<span>{html.escape(labels.get(key, key))}</span>"
            f'<div class="bar"><i style="width: {width}%"></i></div>'
            f'<span class="num">{count}</span>'
            "</div>"
        )
    return '<div class="bars">' + "".join(rows) + "</div>"


def _stats(items: list[tuple[str, object]]) -> str:
    cells = [
        f'<div class="stat"><span>{html.escape(label)}</span><strong>{html.escape(_text(value))}</strong></div>'
        for label, value in items
    ]
    return '<div class="stats">' + "".join(cells) + "</div>"


def _table(headers: list[str], rows: list[list[object]], numeric: set[int] | None = None) -> str:
    numeric = numeric or set()
    head = "".join(
        f'<th class="{"num" if index in numeric else ""}">{html.escape(label)}</th>'
        for index, label in enumerate(headers)
    )
    body = []
    for row in rows:
        cells = "".join(
            f'<td class="{"num" if index in numeric else ""}">{html.escape(_text(value))}</td>'
            for index, value in enumerate(row)
        )
        body.append(f"<tr>{cells}</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def _matrix(title: str, matrix: dict) -> str:
    header = "<tr><th>可能性 \\ 影响</th>" + "".join(
        f'<th class="num">{value} {html.escape(IMPACT_LABELS.get(value, ""))}</th>'
        for value in range(matrix["min"], matrix["max"] + 1)
    ) + "</tr>"
    rows = []
    for row in matrix["rows"]:
        cells = []
        for value in row["impacts"]:
            level = "hot" if value >= 3 else "warm" if value == 2 else ""
            cells.append(f'<td class="{level}">{value}</td>')
        rows.append(
            f"<tr><th>{row['likelihood']} {html.escape(LIKELIHOOD_LABELS.get(row['likelihood'], ''))}</th>"
            + "".join(cells)
            + "</tr>"
        )
    return (
        f"<h3>{html.escape(title)}</h3>"
        f'<table class="matrix"><thead>{header}</thead><tbody>{"".join(rows)}</tbody></table>'
    )


def render_html(model: dict) -> str:
    sections = model["meta"]["sections"]
    parts: list[str] = []
    if "cover" in sections and "cover" in model:
        cover = model["cover"]
        facts = [
            ("客户", cover["client_name"]),
            ("项目编号", cover["engagement_code"]),
            ("评估批次", cover["assessment_code"]),
            ("批次名称", cover["assessment_title"]),
            ("签发时间", _display_time(cover["issued_at"])),
            ("评估人", cover["assessor"] or cover["lead"] or "-"),
        ]
        facts_html = "".join(
            f"<div><dt>{html.escape(label)}</dt><dd>{html.escape(_text(value))}</dd></div>"
            for label, value in facts
        )
        parts.append(
            '<header class="cover">'
            '<p class="eyebrow">安全风险评估报告</p>'
            f"<h1>{html.escape(cover['title'])}</h1>"
            f'<p class="lead">{html.escape(_text(cover["client_name"]))} · '
            f'{html.escape(cover["engagement_code"])}</p>'
            f'<dl class="facts">{facts_html}</dl>'
            "</header>"
        )

    if "summary" in sections and "summary" in model:
        summary = model["summary"]
        severity = summary["risk_by_severity"]
        severity_line = "、".join(
            f"{SEVERITY_LABELS[key]} {severity.get(key, 0)} 项" for key in SEVERITY_ORDER
        )
        parts.append(
            "<section><h2>执行摘要</h2>"
            + _stats(
                [
                    ("资产", summary["assets"]),
                    ("威胁配对", summary["asset_threats"]),
                    ("风险项", summary["risks"]),
                    ("超出偏好", summary["above_appetite"]),
                    ("控制覆盖", f"{summary['risk_coverage_pct']}%"),
                    ("整改完成", f"{summary['remediation_completion_pct']}%"),
                    ("逾期任务", summary["remediation_overdue"]),
                    ("证据文件", summary["evidence_total"]),
                ]
            )
            + f'<p class="note">残余风险分布为 {severity_line}；风险偏好上限 '
            f"{summary['appetite_threshold']} 分，超出 {summary['above_appetite']} 项。"
            f"资产 {summary['assets']} 项，威胁配对 {summary['asset_threats']} 条，"
            f"整改任务 {summary['remediation_total']} 条，统计截至 {summary['as_of']}。</p>"
            "</section>"
        )

    if "assets" in sections and "assets" in model:
        assets = model["assets"]
        parts.append(
            "<section><h2>资产分级</h2>"
            + _stats([("资产总数", assets["total"]), ("威胁目录", assets["threats"]), ("威胁配对", assets["links"])])
            + "<h3>关键度分布</h3>"
            + _bars(assets["by_criticality"], {"critical": "严重", "high": "高", "medium": "中", "low": "低"})
            + "<h3>资产类别</h3>"
            + _bars(assets["by_category"])
            + "<h3>资产类型</h3>"
            + _bars(assets["by_type"])
            + "</section>"
        )

    if "risks" in sections and "risks" in model:
        risks = model["risks"]
        top_rows = [
            [
                item["asset_code"],
                item["asset_name"],
                item["threat_code"],
                item["threat_name"],
                item["inherent_score"],
                item["residual_score"],
                item["residual_severity_label"],
                item["treatment_label"],
            ]
            for item in risks["top"]
        ]
        parts.append(
            "<section><h2>风险热力图</h2>"
            + _stats(
                [
                    ("风险项", risks["total"]),
                    ("平均固有分", risks["average_inherent"]),
                    ("平均残余分", risks["average_residual"]),
                    ("超出偏好", risks["above_appetite"]),
                ]
            )
            + "<h3>残余风险分档</h3>"
            + _bars(risks["by_severity"], risks["by_severity_labels"])
            + "<h3>处置策略</h3>"
            + _bars(risks["by_treatment"])
            + _matrix("固有风险矩阵", risks["matrix_inherent"])
            + _matrix("残余风险矩阵", risks["matrix_residual"])
            + "<h3>主要风险</h3>"
            + _table(
                ["资产", "资产名称", "威胁", "威胁名称", "固有", "残余", "等级", "处置"],
                top_rows,
                {4, 5},
            )
            + "</section>"
        )

    if "controls" in sections and "controls" in model:
        controls = model["controls"]
        soa_rows = [
            [
                row["framework_code"],
                row["framework_name"],
                row["total_controls"],
                row["generated"],
                row["applicable"],
                row["excluded"],
                row["implemented"],
                row["coverage_pct"],
            ]
            for row in controls["soa"]
        ]
        coverage = controls["risk_coverage"]
        cover_text = (
            f"风险覆盖 {coverage['covered']}/{coverage['total']}，覆盖率 {coverage['coverage_pct']}%，"
            f"未覆盖 {coverage['uncovered']} 项，控制映射 {coverage['links']} 条。"
            if coverage["total"]
            else "本批次尚无评分项，无法计算风险覆盖。"
        )
        parts.append(
            "<section><h2>控制覆盖</h2>"
            f'<p class="note">{cover_text}</p>'
            + (
                _table(
                    ["框架", "名称", "条目", "已生成", "适用", "排除", "已实施", "覆盖率%"],
                    soa_rows,
                    {2, 3, 4, 5, 6, 7},
                )
                if soa_rows
                else '<p class="empty">项目尚未生成适用性声明。</p>'
            )
            + "</section>"
        )

    if "remediation" in sections and "remediation" in model:
        remediation = model["remediation"]
        task_rows = [
            [
                item["code"],
                item["title"],
                item["status_label"],
                item["priority_label"],
                item["owner"] or "-",
                item["due_date"] or "-",
                "是" if item["overdue"] else "否",
                item["evidence_count"],
            ]
            for item in remediation["tasks"]
        ]
        parts.append(
            "<section><h2>整改统计</h2>"
            + _stats(
                [
                    ("任务总数", remediation["total"]),
                    ("完成率", f"{remediation['completion_pct']}%"),
                    ("逾期", remediation["overdue"]),
                    ("即将到期", remediation["due_soon"]),
                ]
            )
            + f'<p class="note">逾期口径为截止日期早于 {remediation["as_of"]} 且任务未结束。</p>'
            + "<h3>状态分布</h3>"
            + _bars(remediation["by_status"])
            + "<h3>优先级分布</h3>"
            + _bars(remediation["by_priority"])
            + (
                _table(
                    ["编号", "任务", "状态", "优先级", "负责人", "截止", "逾期", "证据"],
                    task_rows,
                    {7},
                )
                if task_rows
                else '<p class="empty">尚未建立整改任务。</p>'
            )
            + "</section>"
        )

    if "evidence" in sections and "evidence" in model:
        evidence = model["evidence"]
        evidence_rows = [
            [
                item["task_code"],
                item["filename"],
                item["size_bytes"],
                item["sha256_short"],
                item["uploaded_at"],
            ]
            for item in evidence["items"]
        ]
        parts.append(
            "<section><h2>证据摘要</h2>"
            + _stats([("文件数", evidence["total"]), ("总大小（字节）", evidence["total_bytes"])])
            + (
                _table(["任务", "文件", "字节", "SHA-256", "上传时间"], evidence_rows, {2})
                if evidence_rows
                else '<p class="empty">尚未上传证据文件。</p>'
            )
            + '<p class="note">证据正文不内嵌于报告，可按下载接口取回原文件并校验摘要。</p>'
            + "</section>"
        )

    if "trend" in sections and "trend" in model:
        trend = model["trend"]
        trend_rows = [
            [
                point["code"],
                point["title"],
                _display_time(point["issued_at"]),
                point["total"],
                point["average_residual"],
                "、".join(
                    f"{SEVERITY_LABELS[key]} {point['by_severity'].get(key, 0)}"
                    for key in SEVERITY_ORDER
                ),
            ]
            for point in trend["points"]
        ]
        parts.append(
            "<section><h2>趋势</h2>"
            + (
                _table(["批次", "名称", "签发时间", "风险项", "平均残余", "分档"], trend_rows, {3, 4})
                if trend_rows
                else '<p class="empty">尚无已签发批次。</p>'
            )
            + "</section>"
        )

    meta = model["meta"]
    footer = (
        f"AegisGRC · {html.escape(meta['engagement_code'])} · "
        f"{html.escape(meta['assessment_code'])} · 引用已签发批次"
    )
    return (
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
        f"<title>{html.escape(meta['title'])}</title><style>{_CSS}</style></head>"
        f"<body><main class=\"report\">{''.join(parts)}<footer>{footer}</footer></main></body></html>"
    )


def _md_table(headers: list[str], rows: list[list[object]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_text(value) for value in row) + " |")
    return "\n".join(lines)


def _md_bars(counts: dict[str, int], labels: dict[str, str] | None = None) -> str:
    labels = labels or {}
    return "\n".join(
        f"- {labels.get(key, key)}：{count}" for key, count in counts.items()
    )


def _md_matrix(title: str, matrix: dict) -> str:
    headers = ["可能性 \\ 影响"] + [
        f"{value} {IMPACT_LABELS.get(value, '')}"
        for value in range(matrix["min"], matrix["max"] + 1)
    ]
    rows = [
        [f"{row['likelihood']} {LIKELIHOOD_LABELS.get(row['likelihood'], '')}"] + row["impacts"]
        for row in matrix["rows"]
    ]
    return f"### {title}\n\n{_md_table(headers, rows)}"


def render_markdown(model: dict) -> str:
    sections = model["meta"]["sections"]
    parts: list[str] = []
    if "cover" in sections and "cover" in model:
        cover = model["cover"]
        parts.append(f"# {cover['title']}\n")
        parts.append(
            "\n".join(
                [
                    f"- 客户：{_text(cover['client_name'])}",
                    f"- 项目：{cover['engagement_code']} {cover['engagement_name']}",
                    f"- 批次：{cover['assessment_code']} {cover['assessment_title']}",
                    f"- 签发时间：{_display_time(cover['issued_at'])}",
                    f"- 评估人：{_text(cover['assessor'] or cover['lead'])}",
                    "",
                ]
            )
        )

    if "summary" in sections and "summary" in model:
        summary = model["summary"]
        parts.append("## 执行摘要\n")
        parts.append(
            "\n".join(
                [
                    f"- 资产：{summary['assets']}",
                    f"- 威胁配对：{summary['asset_threats']}",
                    f"- 风险项：{summary['risks']}",
                    f"- 超出偏好：{summary['above_appetite']}（上限 {summary['appetite_threshold']}）",
                    f"- 控制覆盖：{summary['risk_coverage_pct']}%",
                    f"- 整改完成率：{summary['remediation_completion_pct']}%",
                    f"- 逾期任务：{summary['remediation_overdue']}",
                    f"- 证据文件：{summary['evidence_total']}",
                    f"- 统计截至：{summary['as_of']}",
                    "",
                ]
            )
        )

    if "assets" in sections and "assets" in model:
        assets = model["assets"]
        parts.append("## 资产分级\n")
        parts.append(
            f"资产 {assets['total']} 项，威胁目录 {assets['threats']} 条，配对 {assets['links']} 条。\n"
        )
        parts.append("### 关键度\n\n" + _md_bars(assets["by_criticality"], {"critical": "严重", "high": "高", "medium": "中", "low": "低"}) + "\n")
        parts.append("### 类别\n\n" + _md_bars(assets["by_category"]) + "\n")
        parts.append("### 类型\n\n" + _md_bars(assets["by_type"]) + "\n")

    if "risks" in sections and "risks" in model:
        risks = model["risks"]
        parts.append("## 风险热力图\n")
        parts.append(
            f"风险项 {risks['total']}，平均固有分 {risks['average_inherent']}，"
            f"平均残余分 {risks['average_residual']}，超出偏好 {risks['above_appetite']}。\n"
        )
        parts.append("### 残余分档\n\n" + _md_bars(risks["by_severity"], risks["by_severity_labels"]) + "\n")
        parts.append("### 处置策略\n\n" + _md_bars(risks["by_treatment"]) + "\n")
        parts.append(_md_matrix("固有风险矩阵", risks["matrix_inherent"]) + "\n")
        parts.append(_md_matrix("残余风险矩阵", risks["matrix_residual"]) + "\n")
        top_rows = [
            [
                item["asset_code"],
                item["asset_name"],
                item["threat_code"],
                item["threat_name"],
                item["inherent_score"],
                item["residual_score"],
                item["residual_severity_label"],
                item["treatment_label"],
            ]
            for item in risks["top"]
        ]
        parts.append("### 主要风险\n\n" + _md_table(["资产", "名称", "威胁", "名称", "固有", "残余", "等级", "处置"], top_rows) + "\n")

    if "controls" in sections and "controls" in model:
        controls = model["controls"]
        coverage = controls["risk_coverage"]
        parts.append("## 控制覆盖\n")
        parts.append(
            f"风险覆盖 {coverage['covered']}/{coverage['total']}，覆盖率 {coverage['coverage_pct']}%，"
            f"控制映射 {coverage['links']} 条。\n"
        )
        if controls["soa"]:
            rows = [
                [
                    row["framework_code"],
                    row["framework_name"],
                    row["total_controls"],
                    row["generated"],
                    row["applicable"],
                    row["excluded"],
                    row["implemented"],
                    row["coverage_pct"],
                ]
                for row in controls["soa"]
            ]
            parts.append(_md_table(["框架", "名称", "条目", "已生成", "适用", "排除", "已实施", "覆盖率%"], rows) + "\n")
        else:
            parts.append("项目尚未生成适用性声明。\n")

    if "remediation" in sections and "remediation" in model:
        remediation = model["remediation"]
        parts.append("## 整改统计\n")
        parts.append(
            f"任务 {remediation['total']}，完成率 {remediation['completion_pct']}%，"
            f"逾期 {remediation['overdue']}，即将到期 {remediation['due_soon']}。\n"
        )
        parts.append("### 状态\n\n" + _md_bars(remediation["by_status"]) + "\n")
        parts.append("### 优先级\n\n" + _md_bars(remediation["by_priority"]) + "\n")
        if remediation["tasks"]:
            rows = [
                [
                    item["code"],
                    item["title"],
                    item["status_label"],
                    item["priority_label"],
                    item["owner"] or "-",
                    item["due_date"] or "-",
                    "是" if item["overdue"] else "否",
                    item["evidence_count"],
                ]
                for item in remediation["tasks"]
            ]
            parts.append(_md_table(["编号", "任务", "状态", "优先级", "负责人", "截止", "逾期", "证据"], rows) + "\n")

    if "evidence" in sections and "evidence" in model:
        evidence = model["evidence"]
        parts.append("## 证据摘要\n")
        parts.append(f"文件 {evidence['total']} 个，共 {evidence['total_bytes']} 字节。\n")
        if evidence["items"]:
            rows = [
                [
                    item["task_code"],
                    item["filename"],
                    item["size_bytes"],
                    item["sha256_short"],
                    item["uploaded_at"],
                ]
                for item in evidence["items"]
            ]
            parts.append(_md_table(["任务", "文件", "字节", "SHA-256", "上传时间"], rows) + "\n")

    if "trend" in sections and "trend" in model:
        trend = model["trend"]
        parts.append("## 趋势\n")
        if trend["points"]:
            rows = [
                [
                    point["code"],
                    point["title"],
                    _display_time(point["issued_at"]),
                    point["total"],
                    point["average_residual"],
                ]
                for point in trend["points"]
            ]
            parts.append(_md_table(["批次", "名称", "签发时间", "风险项", "平均残余"], rows) + "\n")
        else:
            parts.append("尚无已签发批次。\n")

    meta = model["meta"]
    parts.append(
        f"\n---\nAegisGRC · {meta['engagement_code']} · {meta['assessment_code']} · 引用已签发批次\n"
    )
    return "\n".join(parts)


def render_json(model: dict) -> str:
    return json.dumps(model, ensure_ascii=False, sort_keys=True, indent=2)


def render_report(model: dict, fmt: str) -> str:
    if fmt not in REPORT_FORMATS:
        raise ValidationFailure(
            "unsupported report format",
            details={"format": fmt, "allowed": list(REPORT_FORMATS)},
        )
    if fmt == "html":
        return render_html(model)
    if fmt == "markdown":
        return render_markdown(model)
    return render_json(model)


__all__ = ["render_html", "render_json", "render_markdown", "render_report"]
