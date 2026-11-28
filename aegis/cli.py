"""Command line entry point.

``python -m aegis <command>`` is the only operational surface an operator
needs: initialise the database, create the first administrator, run the
server, inspect status, and load a fictional demo dataset for screenshots.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from datetime import date, timedelta
from pathlib import Path

from sqlalchemy import func, select

from aegis import __app_name__, __version__
from aegis.config import ConfigError, Settings
from aegis.db import create_db_engine, create_session_factory, run_migrations, schema_status
from aegis.db.backup import create_backup, restore_backup
from aegis.errors import AppError, NotFound
from aegis.models import (
    Asset,
    AssetThreat,
    Client,
    Control,
    ControlFramework,
    Engagement,
    EvidenceFile,
    RiskAppetite,
    RiskAssessment,
    RiskControlLink,
    RiskItem,
    RemediationTask,
    Report,
    Session as LoginSession,
    SoAEntry,
    Stakeholder,
    Threat,
    User,
)
from aegis.services.asset_import import AssetImportService, csv_template
from aegis.services.assets import AssetService
from aegis.services.auth import AuthContext, AuthService
from aegis.services.clients import ClientService
from aegis.services.controls import ControlService, RiskControlService, SoAService
from aegis.services.engagements import EngagementService
from aegis.services.remediation import (
    PRIORITY_LABELS,
    REMEDIATION_PRIORITIES,
    REMEDIATION_STATUSES,
    STATUS_LABELS as REMEDIATION_STATUS_LABELS,
    EvidenceService,
    RemediationService,
)
from aegis.services.diagnostics import run_diagnostics
from aegis.services.export import export_bundle
from aegis.services.reports import ReportService
from aegis.services.risks import RiskAssessmentService, RiskService
from aegis.services.stakeholders import StakeholderService
from aegis.services.threats import ThreatService
from aegis.storage.cas import EvidenceStore
from aegis.util.time import utcnow


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis", description=f"{__app_name__} {__version__}")
    parser.add_argument("--home", default=None, help="data directory (default: AEGIS_HOME or ./aegis-data)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create the database and apply migrations")

    admin = sub.add_parser("create-admin", help="create the first administrator")
    admin.add_argument("--email", default=None)
    admin.add_argument("--display-name", default=None)
    admin.add_argument("--password", default=None, help="prefer AEGIS_ADMIN_PASSWORD or the interactive prompt")

    user = sub.add_parser("create-user", help="create a member (requires an existing administrator)")
    user.add_argument("--email", required=True)
    user.add_argument("--display-name", required=True)
    user.add_argument("--password", default=None)
    user.add_argument("--role", default="consultant", choices=["admin", "consultant", "viewer"])

    serve = sub.add_parser("serve", help="run the web console")
    serve.add_argument("--host", default=None)
    serve.add_argument("--port", type=int, default=None)
    serve.add_argument("--reload", action="store_true", help="development only")

    sub.add_parser("status", help="show schema, counts and database location")
    sub.add_parser("seed-demo", help="load fictional demo clients and engagements")
    sub.add_parser("prune-sessions", help="delete expired and revoked sessions")

    assets = sub.add_parser("assets", help="asset inventory utilities")
    assets_sub = assets.add_subparsers(dest="assets_command", required=True)
    assets_import = assets_sub.add_parser("import", help="import assets from a CSV file")
    assets_import.add_argument("--engagement", required=True, help="engagement code, e.g. ENG-2026-0001")
    assets_import.add_argument("--file", required=True, type=Path, help="path to the CSV file")
    assets_template = assets_sub.add_parser("template", help="write the CSV template")
    assets_template.add_argument("--out", type=Path, default=None, help="defaults to stdout")
    assets_export = assets_sub.add_parser("export", help="export the asset list as CSV")
    assets_export.add_argument("--engagement", required=True)
    assets_export.add_argument("--out", type=Path, default=None)

    risks = sub.add_parser("risks", help="risk assessment utilities")
    risks_sub = risks.add_subparsers(dest="risks_command", required=True)
    risks_list = risks_sub.add_parser("list", help="list assessment batches of an engagement")
    risks_list.add_argument("--engagement", required=True, help="engagement code")
    risks_export = risks_sub.add_parser("export", help="export one register as CSV")
    risks_export.add_argument("--engagement", required=True)
    risks_export.add_argument("--assessment", required=True, help="assessment code, e.g. RA-0001")
    risks_export.add_argument("--out", type=Path, default=None)

    controls = sub.add_parser("controls", help="control catalog utilities")
    controls_sub = controls.add_subparsers(dest="controls_command", required=True)
    controls_sub.add_parser("frameworks", help="list control frameworks and counts")
    controls_list = controls_sub.add_parser("list", help="list controls of one framework")
    controls_list.add_argument("--framework", required=True, help="framework code, e.g. ISO27001")
    controls_list.add_argument("--domain", default="", help="optional domain code, e.g. A.8")
    controls_coverage = controls_sub.add_parser(
        "coverage", help="risk coverage of one assessment"
    )
    controls_coverage.add_argument("--engagement", required=True)
    controls_coverage.add_argument(
        "--assessment", default=None, help="defaults to the latest issued batch"
    )

    soa = sub.add_parser("soa", help="statement of applicability utilities")
    soa_sub = soa.add_subparsers(dest="soa_command", required=True)
    soa_generate = soa_sub.add_parser("generate", help="create missing SoA entries")
    soa_generate.add_argument("--engagement", required=True)
    soa_generate.add_argument("--framework", required=True)
    soa_export = soa_sub.add_parser("export", help="export one SoA as CSV")
    soa_export.add_argument("--engagement", required=True)
    soa_export.add_argument("--framework", required=True)
    soa_export.add_argument("--out", type=Path, default=None)

    remediation = sub.add_parser("remediation", help="remediation plan utilities")
    remediation_sub = remediation.add_subparsers(dest="remediation_command", required=True)
    remediation_list = remediation_sub.add_parser("list", help="list tasks of an engagement")
    remediation_list.add_argument("--engagement", required=True)
    remediation_list.add_argument("--status", default="", choices=[""] + list(REMEDIATION_STATUSES))
    remediation_list.add_argument(
        "--priority", default="", choices=[""] + list(REMEDIATION_PRIORITIES)
    )
    remediation_list.add_argument("--overdue", action="store_true", help="only overdue tasks")
    remediation_summary = remediation_sub.add_parser("summary", help="status and due counts")
    remediation_summary.add_argument("--engagement", required=True)
    remediation_add = remediation_sub.add_parser("add", help="create a remediation task")
    remediation_add.add_argument("--engagement", required=True)
    remediation_add.add_argument("--title", required=True)
    remediation_add.add_argument("--description", default="")
    remediation_add.add_argument("--priority", default="medium", choices=list(REMEDIATION_PRIORITIES))
    remediation_add.add_argument("--owner", default="")
    remediation_add.add_argument("--due", default="", help="due date, e.g. 2026-12-31")
    remediation_add.add_argument("--notes", default="")
    remediation_transition = remediation_sub.add_parser("transition", help="move a task")
    remediation_transition.add_argument("--engagement", required=True)
    remediation_transition.add_argument("--task", required=True, help="task code, e.g. RT-0001")
    remediation_transition.add_argument("--status", required=True, choices=list(REMEDIATION_STATUSES))
    remediation_transition.add_argument("--note", default="")
    remediation_export = remediation_sub.add_parser("export", help="export tasks as CSV")
    remediation_export.add_argument("--engagement", required=True)
    remediation_export.add_argument("--out", type=Path, default=None)

    evidence = sub.add_parser("evidence", help="evidence file utilities")
    evidence_sub = evidence.add_subparsers(dest="evidence_command", required=True)
    evidence_list = evidence_sub.add_parser("list", help="list evidence of a task")
    evidence_list.add_argument("--engagement", required=True)
    evidence_list.add_argument("--task", required=True, help="task code, e.g. RT-0001")
    evidence_add = evidence_sub.add_parser("add", help="attach a file to a task")
    evidence_add.add_argument("--engagement", required=True)
    evidence_add.add_argument("--task", required=True)
    evidence_add.add_argument("--file", required=True, type=Path)
    evidence_export = evidence_sub.add_parser("export", help="write all evidence files to a folder")
    evidence_export.add_argument("--engagement", required=True)
    evidence_export.add_argument("--task", required=True)
    evidence_export.add_argument("--out", required=True, type=Path)

    report = sub.add_parser("report", help="generate a client report")
    report.add_argument("--engagement", required=True, help="engagement code")
    report.add_argument(
        "--assessment", default=None, help="defaults to the latest issued batch"
    )
    report.add_argument("--format", default="html", choices=["html", "markdown", "json"])
    report.add_argument(
        "--sections", default="", help="comma separated; defaults to every section"
    )
    report.add_argument("--title", default="")
    report.add_argument("--out", type=Path, default=None, help="write the report body here")

    backup = sub.add_parser("backup", help="copy the database and evidence tree")
    backup.add_argument("--out", required=True, type=Path, help="target .db file or directory")

    restore = sub.add_parser("restore", help="restore a backup into this data directory")
    restore.add_argument("--from", dest="source", required=True, type=Path)
    restore.add_argument("--force", action="store_true", help="overwrite existing data")

    export = sub.add_parser("export", help="write all data as JSON plus an evidence folder")
    export.add_argument("--out", required=True, type=Path)

    sub.add_parser("diagnose", help="check schema, integrity, evidence and reports")
    return parser


def _settings(args) -> Settings:
    return Settings.load(home=args.home)


def _open(settings: Settings):
    engine = create_db_engine(settings)
    run_migrations(engine)
    return engine, create_session_factory(engine)


def _cli_ctx(user: User) -> AuthContext:
    now = utcnow()
    transient = LoginSession(
        id="cli",
        user_id=user.id,
        token_hash="",
        csrf_token="",
        created_at=now,
        expires_at=now,
        last_seen_at=now,
        ip="cli",
        user_agent="cli",
    )
    return AuthContext(user=user, session=transient, via="cli")


def _prompt_password(env_name: str = "AEGIS_ADMIN_PASSWORD") -> str:
    import os

    value = os.environ.get(env_name)
    if value:
        return value
    return getpass.getpass("Password (10+ chars, letters and digits): ")


def cmd_init(settings: Settings) -> int:
    engine = create_db_engine(settings)
    try:
        applied = run_migrations(engine)
        status = schema_status(engine)
    finally:
        engine.dispose()
    print(f"database: {settings.database_url}")
    print(f"schema:   {status['current']}/{status['latest']}")
    if applied:
        for migration in applied:
            print(f"applied:  v{migration.version} {migration.name}")
    else:
        print("applied:  none (already current)")
    return 0


def cmd_create_admin(args, settings: Settings) -> int:
    from aegis.security.passwords import validate_password

    email = args.email or input("Email: ")
    display_name = args.display_name or input("Display name: ")
    password = args.password or _prompt_password()
    validate_password(password)
    engine, factory = _open(settings)
    with factory() as db:
        service = AuthService(db, settings)
        user, _ = service.bootstrap(
            email=email,
            display_name=display_name,
            password=password,
            ip="cli",
            user_agent="aegis-cli",
        )
        print(f"created administrator: {user.email} ({user.id})")
    engine.dispose()
    return 0


def cmd_create_user(args, settings: Settings) -> int:
    from aegis.security.passwords import validate_password

    password = args.password or _prompt_password("AEGIS_USER_PASSWORD")
    validate_password(password)
    engine, factory = _open(settings)
    with factory() as db:
        admin = db.execute(
            select(User).where(User.role == "admin", User.is_active.is_(True)).limit(1)
        ).scalar_one_or_none()
        if admin is None:
            print("error: no active administrator found; run create-admin first", file=sys.stderr)
            return 2
        user = AuthService(db, settings).create_user(
            _cli_ctx(admin),
            email=args.email,
            display_name=args.display_name,
            password=password,
            role=args.role,
            ip="cli",
            user_agent="aegis-cli",
        )
        print(f"created user: {user.email} ({user.role})")
    engine.dispose()
    return 0


def cmd_serve(args, settings: Settings) -> int:
    import uvicorn

    from aegis.app import create_app

    host = args.host or settings.host
    port = args.port or settings.port
    app = create_app(settings)
    print(f"{__app_name__} {__version__} listening on http://{host}:{port}")
    uvicorn.run(app, host=host, port=port, log_level="info")
    return 0


def cmd_status(settings: Settings) -> int:
    engine, factory = _open(settings)
    with factory() as db:
        counts = {
            "users": int(db.execute(select(func.count(User.id)).select_from(User)).scalar() or 0),
            "clients": int(db.execute(select(func.count(Client.id)).select_from(Client)).scalar() or 0),
            "engagements": int(
                db.execute(select(func.count(Engagement.id)).select_from(Engagement)).scalar() or 0
            ),
            "stakeholders": int(
                db.execute(select(func.count(Stakeholder.id)).select_from(Stakeholder)).scalar() or 0
            ),
            "assets": int(
                db.execute(select(func.count(Asset.id)).select_from(Asset)).scalar() or 0
            ),
            "threats": int(
                db.execute(select(func.count(Threat.id)).select_from(Threat)).scalar() or 0
            ),
            "threat_links": int(
                db.execute(select(func.count(AssetThreat.id)).select_from(AssetThreat)).scalar() or 0
            ),
            "assessments": int(
                db.execute(select(func.count(RiskAssessment.id)).select_from(RiskAssessment)).scalar()
                or 0
            ),
            "risk_items": int(
                db.execute(select(func.count(RiskItem.id)).select_from(RiskItem)).scalar() or 0
            ),
            "risk_appetite": int(
                db.execute(select(func.count(RiskAppetite.id)).select_from(RiskAppetite)).scalar()
                or 0
            ),
            "frameworks": int(
                db.execute(
                    select(func.count(ControlFramework.id)).select_from(ControlFramework)
                ).scalar()
                or 0
            ),
            "controls": int(
                db.execute(select(func.count(Control.id)).select_from(Control)).scalar() or 0
            ),
            "soa_entries": int(
                db.execute(select(func.count(SoAEntry.id)).select_from(SoAEntry)).scalar() or 0
            ),
            "risk_controls": int(
                db.execute(
                    select(func.count(RiskControlLink.id)).select_from(RiskControlLink)
                ).scalar()
                or 0
            ),
            "remediation_tasks": int(
                db.execute(
                    select(func.count(RemediationTask.id)).select_from(RemediationTask)
                ).scalar()
                or 0
            ),
            "evidence_files": int(
                db.execute(select(func.count(EvidenceFile.id)).select_from(EvidenceFile)).scalar()
                or 0
            ),
            "reports": int(
                db.execute(select(func.count(Report.id)).select_from(Report)).scalar() or 0
            ),
        }
        status = schema_status(engine)
    engine.dispose()
    print(f"{__app_name__} {__version__}  env={settings.environment}")
    print(f"data home: {settings.home}")
    print(f"database:  {settings.database_url}")
    print(f"schema:    {status['current']}/{status['latest']}")
    for key, value in counts.items():
        print(f"{key + ':':<14}{value}")
    return 0


def cmd_seed_demo(args, settings: Settings) -> int:
    """Load a fictional dataset. Safe to run once; refuses to duplicate it."""
    engine, factory = _open(settings)
    demo_email = "consultant@aegis.local"
    demo_password = "DemoPass12345"
    with factory() as db:
        admin = db.execute(
            select(User).where(User.role == "admin", User.is_active.is_(True)).limit(1)
        ).scalar_one_or_none()
        created_admin = False
        if admin is None:
            admin, _ = AuthService(db, settings).bootstrap(
                email=demo_email,
                display_name="演示顾问",
                password=demo_password,
                ip="cli",
                user_agent="aegis-cli",
            )
            created_admin = True
        existing = db.execute(select(Client).where(Client.code == "CL-0001")).scalar_one_or_none()
        if existing is not None:
            print("demo data already present; nothing to do")
            engine.dispose()
            return 0
        ctx = _cli_ctx(admin)
        clients = ClientService(db)
        engagements = EngagementService(db)
        stakeholders = StakeholderService(db)

        north = clients.create(
            ctx,
            code="CL-0001",
            name="北辰智造集团",
            industry="高端制造",
            contact_name="周敏",
            contact_email="zhou.min@beichen.example",
            contact_phone="021-6000-1000",
            status="active",
            notes="年度信息安全风险评估框架客户。",
        )
        bank = clients.create(
            ctx,
            code="CL-0002",
            name="澜江农商银行",
            industry="金融",
            contact_name="李承泽",
            contact_email="li.chengze@lanjiang.example",
            status="prospect",
            notes="正在洽谈等保 2.0 三级测评陪跑。",
        )
        clinic = clients.create(
            ctx,
            code="CL-0003",
            name="和宁医疗科技",
            industry="医疗健康",
            contact_name="陈曦",
            contact_email="chen.xi@hening.example",
            status="active",
        )

        e1 = engagements.create(
            ctx,
            client_id=north.id,
            code="ENG-2026-0001",
            name="北辰集团 2026 年度安全风险评估",
            engagement_type="risk_assessment",
            start_date="2026-10-08",
            end_date="2026-12-18",
            lead_user_id=admin.id,
            scope_summary="总部园区、两个生产基地与混合云环境；覆盖核心 MES、ERP 与办公网。",
            objectives="识别关键业务资产面临的 top 风险，形成整改优先级与年度预算建议。",
        )
        engagements.transition(ctx, e1.id, "scoping", note="完成入场会与范围确认")
        engagements.transition(ctx, e1.id, "fieldwork", note="开始资产访谈与样本抽查")

        e2 = engagements.create(
            ctx,
            client_id=bank.id,
            code="ENG-2026-0002",
            name="澜江农商银行等保三级差距分析",
            engagement_type="compliance_audit",
            start_date="2026-11-02",
            end_date="2027-01-15",
            lead_user_id=admin.id,
            scope_summary="核心业务系统、网上银行与灾备中心。",
            objectives="对照等保 2.0 三级要求识别差距，输出整改清单与复测计划。",
        )
        engagements.transition(ctx, e2.id, "scoping", note="资料预审完成")

        e3 = engagements.create(
            ctx,
            client_id=clinic.id,
            code="ENG-2026-0003",
            name="和宁医疗数据出境合规咨询",
            engagement_type="security_planning",
            start_date="2026-11-10",
            end_date="2026-12-31",
            scope_summary="互联网医院平台与跨境科研协作数据流。",
            objectives="梳理数据出境场景，形成申报路径与整改路线图。",
        )

        stakeholder_rows = [
            (e1.id, "周敏", "集团 CIO", "北辰智造集团", "ci o@beichen.example", "high", "high"),
            (e1.id, "王海", "信息安全经理", "北辰智造集团", "wang.hai@beichen.example", "medium", "high"),
            (e2.id, "李承泽", "科技部总经理", "澜江农商银行", "li.chengze@lanjiang.example", "high", "high"),
        ]
        for engagement_id, name, role_title, organization, email, influence, interest in stakeholder_rows:
            stakeholders.create(
                ctx,
                engagement_id,
                name=name,
                role_title=role_title,
                organization=organization,
                email=email.replace(" ", ""),
                influence=influence,
                interest=interest,
            )

        assets = AssetService(db)
        threats = ThreatService(db)
        mes = assets.create(
            ctx,
            e1.id,
            name="生产执行系统 MES",
            asset_type="business",
            category="application",
            owner="王海",
            department="信息中心",
            location="总部园区 A 机房",
            confidentiality=3,
            integrity=3,
            availability=4,
            description="承载排产、工单与质量追溯，停机直接影响两条产线。",
        )
        erp = assets.create(
            ctx,
            e1.id,
            name="ERP 财务数据库",
            asset_type="business",
            category="database",
            owner="赵蕾",
            department="财务部",
            location="总部园区 A 机房",
            confidentiality=4,
            integrity=3,
            availability=3,
        )
        core_switch = assets.create(
            ctx,
            e1.id,
            name="园区核心交换机",
            asset_type="supporting",
            category="network",
            owner="孙鹏",
            department="信息中心",
            location="总部园区 A 机房",
            confidentiality=2,
            integrity=2,
            availability=4,
        )
        bastion = assets.create(
            ctx,
            e1.id,
            name="运维堡垒机",
            asset_type="supporting",
            category="server",
            owner="孙鹏",
            department="信息中心",
            location="总部园区 A 机房",
            confidentiality=3,
            integrity=4,
            availability=3,
            description="全部生产服务器运维入口，凭据集中托管。",
        )
        assets.create(
            ctx,
            e1.id,
            name="办公终端（120 台）",
            asset_type="supporting",
            category="endpoint",
            owner="行政部",
            department="行政部",
            location="总部与生产基地",
            confidentiality=2,
            integrity=1,
            availability=1,
        )

        ransomware = threats.create(
            ctx,
            e1.id,
            name="勒索软件加密生产数据",
            category="malicious",
            actor="external",
            description="通过钓鱼邮件或暴露面入侵后横向移动，加密数据库与文件服务器。",
        )
        phishing = threats.create(
            ctx,
            e1.id,
            name="钓鱼邮件窃取运维凭据",
            category="malicious",
            actor="external",
        )
        mistake = threats.create(
            ctx,
            e1.id,
            name="外包人员误操作导致配置丢失",
            category="insider",
            actor="third_party",
        )
        power = threats.create(
            ctx,
            e1.id,
            name="机房供电中断",
            category="environmental",
            actor="nature",
        )

        mes_ransom = assets.link_threat(
            ctx,
            mes.id,
            threat_id=ransomware.id,
            vulnerability="生产网与办公网未做 VLAN 隔离，终端可直接访问 MES 端口。",
            exposure="high",
        )
        bastion_phishing = assets.link_threat(
            ctx,
            bastion.id,
            threat_id=phishing.id,
            vulnerability="堡垒机未启用多因素认证，仅靠静态口令。",
            exposure="high",
        )
        erp_ransom = assets.link_threat(
            ctx,
            erp.id,
            threat_id=ransomware.id,
            vulnerability="数据库备份每日全量落本地 NAS，未做离线副本。",
            exposure="medium",
        )
        switch_power = assets.link_threat(
            ctx,
            core_switch.id,
            threat_id=power.id,
            vulnerability="机房 UPS 电池组已超服役年限，未做带载放电测试。",
            exposure="medium",
        )
        mes_mistake = assets.link_threat(
            ctx,
            mes.id,
            threat_id=mistake.id,
            vulnerability="变更窗口外允许直接操作生产配置，无审批留痕。",
            exposure="medium",
        )

        assessments = RiskAssessmentService(db)
        risks = RiskService(db)
        assessments.set_appetite(
            ctx,
            e1.id,
            max_acceptable_score=12,
            statement="残余分值不超过 12，超过需提交管理层评审。",
        )
        first = assessments.create(
            ctx,
            e1.id,
            title="2026 年首轮风险评估",
            assessor="演示顾问",
            summary="覆盖核心业务系统与支撑设施，按 5×5 矩阵完成首轮打分。",
        )
        first_scores = [
            (mes_ransom, 4, 4, 3, 3, "mitigate", "已完成生产网分区，离线备份待落地。"),
            (erp_ransom, 4, 5, 3, 4, "mitigate", "备份保留 30 天，异地副本仍在建设中。"),
            (bastion_phishing, 4, 4, 2, 3, "mitigate", "上线多因素认证后可显著降低凭据泄露影响。"),
            (switch_power, 2, 5, 2, 3, "mitigate", "更换 UPS 电池组并增加带载测试。"),
            (mes_mistake, 3, 3, 2, 2, "mitigate", "变更审批流已纳入运维平台。"),
        ]
        for link, likelihood, impact, residual_l, residual_i, treatment, rationale in first_scores:
            risks.add(
                ctx,
                first.id,
                asset_threat_id=link.id,
                likelihood=likelihood,
                impact=impact,
                residual_likelihood=residual_l,
                residual_impact=residual_i,
                treatment=treatment,
                rationale=rationale,
            )
        assessments.issue(ctx, first.id)

        second = assessments.create(
            ctx,
            e1.id,
            title="2026 年复评（草稿）",
            assessor="演示顾问",
            summary="复核首轮处置措施落地情况，供版本对比使用。",
        )
        second_scores = [
            (mes_ransom, 4, 4, 2, 3, "mitigate", "离线备份已上线，按月演练恢复。"),
            (erp_ransom, 4, 5, 3, 3, "mitigate", "异地副本完成，恢复演练通过。"),
            (bastion_phishing, 4, 4, 2, 2, "mitigate", "多因素认证覆盖全部运维账号。"),
            (switch_power, 2, 5, 1, 3, "mitigate", "电池组更换完成，季度带载测试。"),
            (mes_mistake, 3, 3, 2, 2, "accept", "客户接受残余风险，保留审批留痕。"),
        ]
        for link, likelihood, impact, residual_l, residual_i, treatment, rationale in second_scores:
            risks.add(
                ctx,
                second.id,
                asset_threat_id=link.id,
                likelihood=likelihood,
                impact=impact,
                residual_likelihood=residual_l,
                residual_impact=residual_i,
                treatment=treatment,
                rationale=rationale,
            )

        iso = db.execute(
            select(ControlFramework).where(ControlFramework.code == "ISO27001")
        ).scalar_one()
        mlps = db.execute(
            select(ControlFramework).where(ControlFramework.code == "MLPS")
        ).scalar_one()
        soa = SoAService(db)
        soa.generate(ctx, e1.id, iso.id)
        entries = {control.code: entry for entry, control in soa.entries(ctx, e1.id, iso.id)}
        for code, reason, owner in (
            ("A.5.1", "信息安全方针已经管理层批准发布，每年评审一次。", "王海"),
            ("A.5.2", "已在岗位说明书中明确信息安全职责，覆盖到部门负责人。", "周敏"),
            ("A.5.7", "订阅行业威胁情报，每月形成简报。", "王海"),
            ("A.8.13", "核心数据库每日全量备份，离线副本已上线。", "孙鹏"),
            ("A.8.15", "生产系统日志集中采集，保留 180 天。", "孙鹏"),
            ("A.8.24", "传输与存储使用国密算法，密钥由专人保管。", "孙鹏"),
        ):
            soa.update(
                ctx,
                entries[code].id,
                implementation_status="implemented",
                justification=reason,
                owner=owner,
            )
        for code, reason, owner in (
            ("A.8.2", "堡垒机多因素认证已覆盖大部分账号，剩余本地账号待迁移。", "孙鹏"),
            ("A.8.8", "漏洞扫描每季度执行，修复时限尚未纳入考核。", "王海"),
            ("A.5.24", "事件管理流程已起草，尚未完成桌面演练。", "王海"),
            ("A.7.11", "UPS 电池组更换完成，带载测试按季度执行。", "孙鹏"),
        ):
            soa.update(
                ctx,
                entries[code].id,
                implementation_status="in_progress",
                justification=reason,
                owner=owner,
            )
        soa.update(
            ctx,
            entries["A.7.4"].id,
            applicable=False,
            implementation_status="not_started",
            justification="总部机房为租赁机柜，物理监控由机房服务商承担并在合同中约定。",
        )
        soa.generate(ctx, e2.id, mlps.id)

        first_items = {
            (item.asset_name, item.threat_name): item
            for item in db.execute(
                select(RiskItem).where(RiskItem.assessment_id == first.id)
            ).scalars()
        }
        links = RiskControlService(db)
        links.link(
            ctx,
            first_items[("生产执行系统 MES", "勒索软件加密生产数据")].id,
            control_id=entries["A.8.13"].control_id,
            coverage="full",
            notes="离线备份与恢复演练直接降低加密后的数据丢失。",
        )
        links.link(
            ctx,
            first_items[("生产执行系统 MES", "勒索软件加密生产数据")].id,
            control_id=entries["A.8.22"].control_id,
            coverage="partial",
            notes="生产网已分区，办公终端到 MES 的访问仍在收敛。",
        )
        links.link(
            ctx,
            first_items[("运维堡垒机", "钓鱼邮件窃取运维凭据")].id,
            control_id=entries["A.8.2"].control_id,
            coverage="full",
            notes="特权账号统一经堡垒机接入并强制多因素认证。",
        )

        remediation = RemediationService(db, EvidenceStore(settings.evidence_path))
        today = date.today()
        rt1 = remediation.create(
            ctx,
            e1.id,
            title="完成 MES 生产网与办公网分区",
            description="按 VLAN 与防火墙策略隔离生产网，收敛办公终端到 MES 的访问路径。",
            priority="high",
            owner="孙鹏",
            due_date=today - timedelta(days=5),
            risk_item_id=first_items[("生产执行系统 MES", "勒索软件加密生产数据")].id,
        )
        remediation.transition(ctx, rt1.id, "in_progress", note="分区方案已评审")
        remediation.create(
            ctx,
            e1.id,
            title="建设 ERP 数据库异地副本",
            description="在异地机房部署每日增量副本，季度执行恢复演练并留存记录。",
            priority="medium",
            owner="赵蕾",
            due_date=today + timedelta(days=14),
            risk_item_id=first_items[("ERP 财务数据库", "勒索软件加密生产数据")].id,
        )
        rt3 = remediation.create(
            ctx,
            e1.id,
            title="更换机房 UPS 电池组",
            description="更换超期电池组并完成带载放电测试。",
            priority="low",
            owner="王海",
            due_date=today - timedelta(days=20),
            risk_item_id=first_items[("园区核心交换机", "机房供电中断")].id,
        )
        remediation.transition(ctx, rt3.id, "in_progress")
        remediation.transition(ctx, rt3.id, "done", note="电池组更换与测试完成")
        EvidenceService(db, EvidenceStore(settings.evidence_path)).attach(
            ctx,
            rt1.id,
            filename="mes-segmentation-plan.txt",
            data=(
                "MES 生产网分区方案（演示文件）\n"
                "1. 生产网与办公网按 VLAN 隔离。\n"
                "2. 仅允许运维堡垒机跳转访问 MES 端口。\n"
                "3. 变更窗口外禁止直接操作生产配置。\n"
            ).encode("utf-8"),
            content_type="text/plain",
        )

        print("demo data loaded:")
        print(f"  clients:     {north.code}, {bank.code}, {clinic.code}")
        print(f"  engagements: {e1.code}, {e2.code}, {e3.code}")
        print(f"  assets:      {e1.code} 下有 5 项资产、4 类威胁、5 条关联")
        print(f"  risks:       {e1.code} 下有 2 个评估批次（1 已签发、1 草稿）")
        print(f"  controls:    ISO 27001 93 项、NIST CSF 22 项、等保 2.0 70 项")
        print(f"  soa:         {e1.code} ISO 27001、{e2.code} 等保 2.0")
        print(f"  coverage:    {first.code} 已覆盖 2/5，保留 3 项未覆盖风险")
        print(f"  remediation: {e1.code} 下 3 个任务（1 逾期、1 进行中、1 已完成），1 份证据")
        if created_admin:
            print(f"  demo admin:  {demo_email} / {demo_password}")
    engine.dispose()
    return 0


def cmd_prune_sessions(args, settings: Settings) -> int:
    engine, factory = _open(settings)
    with factory() as db:
        removed = AuthService(db, settings).cleanup_expired()
    engine.dispose()
    print(f"removed {removed} expired or revoked sessions")
    return 0


def cmd_assets(args, settings: Settings) -> int:
    if args.assets_command == "template":
        text = csv_template()
        if args.out:
            args.out.write_text(text, encoding="utf-8")
            print(f"template written to {args.out}")
        else:
            sys.stdout.write(text)
        return 0

    engine, factory = _open(settings)
    try:
        with factory() as db:
            ctx = _cli_ctx(_operating_user(db))
            engagement = db.execute(
                select(Engagement).where(Engagement.code == args.engagement)
            ).scalar_one_or_none()
            if engagement is None:
                print(f"error: engagement not found: {args.engagement}", file=sys.stderr)
                return 2

            if args.assets_command == "import":
                if not args.file.exists():
                    print(f"error: file not found: {args.file}", file=sys.stderr)
                    return 2
                result = AssetImportService(db).import_bytes(
                    ctx,
                    engagement.id,
                    args.file.read_bytes(),
                    filename=args.file.name,
                )
                print(
                    f"imported {result['imported']}, skipped {result['skipped']}, "
                    f"failed {result['failed']}"
                )
                for error in result["errors"]:
                    print(f"  row {error['row']}: {error['message']}")
                return 0 if result["failed"] == 0 else 1

            rows, total, _, _ = AssetService(db).list(ctx, engagement.id, page_size=200)
            lines = [
                "code,name,asset_type,category,owner,department,location,"
                "confidentiality,integrity,availability,criticality,lifecycle_status"
            ]
            for row in rows:
                lines.append(
                    ",".join(
                        _csv_cell(value)
                        for value in (
                            row.code,
                            row.name,
                            row.asset_type,
                            row.category,
                            row.owner,
                            row.department,
                            row.location,
                            row.confidentiality,
                            row.integrity,
                            row.availability,
                            row.criticality,
                            row.lifecycle_status,
                        )
                    )
                )
            text = "\ufeff" + "\n".join(lines) + "\n"
            if args.out:
                args.out.write_text(text, encoding="utf-8")
                print(f"exported {total} assets to {args.out}")
            else:
                sys.stdout.write(text)
            return 0
    finally:
        engine.dispose()


def cmd_risks(args, settings: Settings) -> int:
    engine, factory = _open(settings)
    try:
        with factory() as db:
            ctx = _cli_ctx(_operating_user(db))
            engagement = db.execute(
                select(Engagement).where(Engagement.code == args.engagement)
            ).scalar_one_or_none()
            if engagement is None:
                print(f"error: engagement not found: {args.engagement}", file=sys.stderr)
                return 2

            service = RiskAssessmentService(db)
            if args.risks_command == "list":
                rows, _, _, _ = service.list(ctx, engagement.id, page_size=200)
                if not rows:
                    print(f"no assessments for {engagement.code}")
                    return 0
                print(f"{'code':<10}{'status':<8}{'items':<7}{'residual':<10}title")
                for row in rows:
                    stats = service.summary(ctx, row.id)
                    print(
                        f"{row.code:<10}{row.status:<8}{stats['total']:<7}"
                        f"{stats['average_residual']:<10}{row.title}"
                    )
                return 0

            assessment = db.execute(
                select(RiskAssessment).where(
                    RiskAssessment.engagement_id == engagement.id,
                    RiskAssessment.code == args.assessment,
                )
            ).scalar_one_or_none()
            if assessment is None:
                print(
                    f"error: assessment not found: {args.assessment}", file=sys.stderr
                )
                return 2

            lines = [
                "asset_code,asset_name,threat_code,threat_name,likelihood,impact,"
                "inherent_score,inherent_severity,residual_likelihood,residual_impact,"
                "residual_score,residual_severity,treatment,rationale"
            ]
            for item in service.items_for(assessment.id):
                lines.append(
                    ",".join(
                        _csv_cell(value)
                        for value in (
                            item.asset_code,
                            item.asset_name,
                            item.threat_code,
                            item.threat_name,
                            item.likelihood,
                            item.impact,
                            item.inherent_score,
                            item.inherent_severity,
                            item.residual_likelihood,
                            item.residual_impact,
                            item.residual_score,
                            item.residual_severity,
                            item.treatment,
                            item.rationale,
                        )
                    )
                )
            text = "\ufeff" + "\n".join(lines) + "\n"
            if args.out:
                args.out.write_text(text, encoding="utf-8")
                print(f"exported {len(lines) - 1} risks to {args.out}")
            else:
                sys.stdout.write(text)
            return 0
    finally:
        engine.dispose()


def cmd_controls(args, settings: Settings) -> int:
    engine, factory = _open(settings)
    try:
        with factory() as db:
            ctx = _cli_ctx(_operating_user(db))
            service = ControlService(db)
            if args.controls_command == "frameworks":
                rows = service.frameworks(ctx)
                counts = service.framework_counts([row.id for row in rows])
                print(f"{'code':<12}{'version':<9}{'controls':<10}name")
                for row in rows:
                    print(
                        f"{row.code:<12}{row.version:<9}{counts.get(row.id, 0):<10}{row.name}"
                    )
                return 0

            if args.controls_command == "list":
                framework = service.framework_by_code(ctx, args.framework)
                rows = service.all_controls(ctx, framework.id)
                if args.domain:
                    rows = [row for row in rows if row.domain == args.domain]
                if not rows:
                    print(f"no controls for {framework.code} {args.domain}".strip())
                    return 0
                print(f"{'code':<10}{'domain':<8}title")
                for row in rows:
                    print(f"{row.code:<10}{row.domain:<8}{row.title}")
                return 0

            engagement = db.execute(
                select(Engagement).where(Engagement.code == args.engagement)
            ).scalar_one_or_none()
            if engagement is None:
                print(f"error: engagement not found: {args.engagement}", file=sys.stderr)
                return 2
            risk_service = RiskControlService(db)
            assessment = None
            if args.assessment:
                assessment = db.execute(
                    select(RiskAssessment).where(
                        RiskAssessment.engagement_id == engagement.id,
                        RiskAssessment.code == args.assessment,
                    )
                ).scalar_one_or_none()
                if assessment is None:
                    print(
                        f"error: assessment not found: {args.assessment}",
                        file=sys.stderr,
                    )
                    return 2
            else:
                assessment = risk_service.default_assessment(ctx, engagement.id)
            if assessment is None:
                print(f"no assessments for {engagement.code}")
                return 0

            result = risk_service.coverage(ctx, assessment.id)
            summary = result["summary"]
            print(f"assessment: {assessment.code} {assessment.title}")
            print(
                f"risk coverage: {summary['covered']}/{summary['total']} "
                f"({summary['coverage_pct']}%)  links={summary['links']}"
            )
            by_framework = summary["by_framework"]
            if by_framework:
                parts = [f"{code}={count}" for code, count in sorted(by_framework.items())]
                print("covered by framework: " + ", ".join(parts))
            uncovered = [row for row in result["rows"] if not row["covered"]]
            if uncovered:
                print(f"uncovered: {len(uncovered)}")
                for row in uncovered:
                    item = row["item"]
                    print(
                        f"  {item.asset_code} {item.asset_name} / "
                        f"{item.threat_code} {item.threat_name} "
                        f"(residual {item.residual_score})"
                    )
            return 0
    finally:
        engine.dispose()


def cmd_soa(args, settings: Settings) -> int:
    engine, factory = _open(settings)
    try:
        with factory() as db:
            ctx = _cli_ctx(_operating_user(db))
            engagement = db.execute(
                select(Engagement).where(Engagement.code == args.engagement)
            ).scalar_one_or_none()
            if engagement is None:
                print(f"error: engagement not found: {args.engagement}", file=sys.stderr)
                return 2
            framework = ControlService(db).framework_by_code(ctx, args.framework)
            service = SoAService(db)
            if args.soa_command == "generate":
                result = service.generate(ctx, engagement.id, framework.id)
                print(
                    f"generated {result['created']} entries, "
                    f"skipped {result['skipped']} of {result['total']}"
                )
                return 0

            rows = service.export_rows(ctx, engagement.id, framework.id)
            if not rows:
                print(
                    f"no statement of applicability for {engagement.code} "
                    f"{framework.code}"
                )
                return 0
            lines = [
                "control_code,control_title,domain,domain_label,applicable,"
                "implementation_status,owner,justification,notes"
            ]
            for row in rows:
                lines.append(
                    ",".join(
                        _csv_cell(row[key])
                        for key in (
                            "control_code",
                            "control_title",
                            "domain",
                            "domain_label",
                            "applicable",
                            "implementation_status",
                            "owner",
                            "justification",
                            "notes",
                        )
                    )
                )
            text = "\ufeff" + "\n".join(lines) + "\n"
            if args.out:
                args.out.write_text(text, encoding="utf-8")
                print(f"exported {len(rows)} entries to {args.out}")
            else:
                sys.stdout.write(text)
            return 0
    finally:
        engine.dispose()


def cmd_remediation(args, settings: Settings) -> int:
    engine, factory = _open(settings)
    try:
        with factory() as db:
            ctx = _cli_ctx(_operating_user(db))
            engagement = db.execute(
                select(Engagement).where(Engagement.code == args.engagement)
            ).scalar_one_or_none()
            if engagement is None:
                print(f"error: engagement not found: {args.engagement}", file=sys.stderr)
                return 2
            service = RemediationService(db, EvidenceStore(settings.evidence_path))

            if args.remediation_command == "list":
                rows, total, _, _ = service.list(
                    ctx,
                    engagement.id,
                    status=args.status,
                    priority=args.priority,
                    overdue=args.overdue,
                    page_size=200,
                )
                if not rows:
                    print(f"no remediation tasks for {engagement.code}")
                    return 0
                print(f"{'code':<9}{'status':<13}{'priority':<10}{'due':<12}{'owner':<10}title")
                for row in rows:
                    print(
                        f"{row.code:<9}"
                        f"{REMEDIATION_STATUS_LABELS.get(row.status, row.status):<13}"
                        f"{PRIORITY_LABELS.get(row.priority, row.priority):<10}"
                        f"{row.due_date or '-':<12}"
                        f"{row.owner or '-':<10}"
                        f"{row.title}"
                    )
                print(f"total {total}")
                return 0

            if args.remediation_command == "summary":
                summary = service.summary(ctx, engagement.id)
                print(f"total: {summary['total']}")
                for status in REMEDIATION_STATUSES:
                    print(f"{status + ':':<14}{summary['by_status'][status]}")
                print(f"{'overdue:':<14}{summary['overdue']}")
                print(f"{'due_soon:':<14}{summary['due_soon']}")
                print(f"{'completion:':<14}{summary['completion_pct']}%")
                return 0

            if args.remediation_command == "add":
                task = service.create(
                    ctx,
                    engagement.id,
                    title=args.title,
                    description=args.description,
                    priority=args.priority,
                    owner=args.owner,
                    due_date=args.due,
                    notes=args.notes,
                )
                print(f"created {task.code} {task.title} (due {task.due_date or '-'})")
                return 0

            if args.remediation_command == "transition":
                task = _task_by_code(db, engagement.id, args.task)
                if task is None:
                    print(f"error: task not found: {args.task}", file=sys.stderr)
                    return 2
                task = service.transition(ctx, task.id, args.status, note=args.note)
                print(
                    f"{task.code}: {REMEDIATION_STATUS_LABELS.get(task.status, task.status)}"
                )
                return 0

            rows, total, _, _ = service.list(ctx, engagement.id, page_size=1000)
            counts = EvidenceService(
                db, EvidenceStore(settings.evidence_path)
            ).counts_for_tasks([row.id for row in rows])
            lines = [
                "code,title,priority,status,owner,due_date,risk_snapshot,evidence_count"
            ]
            for row in rows:
                lines.append(
                    ",".join(
                        _csv_cell(value)
                        for value in (
                            row.code,
                            row.title,
                            row.priority,
                            row.status,
                            row.owner,
                            row.due_date.isoformat() if row.due_date else "",
                            row.risk_snapshot,
                            counts.get(row.id, 0),
                        )
                    )
                )
            text = "\ufeff" + "\n".join(lines) + "\n"
            if args.out:
                args.out.write_text(text, encoding="utf-8")
                print(f"exported {len(rows)} tasks to {args.out}")
            else:
                sys.stdout.write(text)
            return 0
    finally:
        engine.dispose()


def cmd_evidence(args, settings: Settings) -> int:
    engine, factory = _open(settings)
    try:
        with factory() as db:
            ctx = _cli_ctx(_operating_user(db))
            engagement = db.execute(
                select(Engagement).where(Engagement.code == args.engagement)
            ).scalar_one_or_none()
            if engagement is None:
                print(f"error: engagement not found: {args.engagement}", file=sys.stderr)
                return 2
            task = _task_by_code(db, engagement.id, args.task)
            if task is None:
                print(f"error: task not found: {args.task}", file=sys.stderr)
                return 2
            service = EvidenceService(db, EvidenceStore(settings.evidence_path))

            if args.evidence_command == "list":
                rows = service.list(ctx, task.id)
                if not rows:
                    print(f"no evidence for {task.code}")
                    return 0
                print(f"{'sha256':<14}{'bytes':<10}{'content_type':<24}filename")
                for row in rows:
                    print(
                        f"{row.sha256[:12]:<14}{row.size_bytes:<10}"
                        f"{(row.content_type or '-'):<24}{row.filename}"
                    )
                return 0

            if args.evidence_command == "add":
                if not args.file.exists():
                    print(f"error: file not found: {args.file}", file=sys.stderr)
                    return 2
                row, created = service.attach(
                    ctx,
                    task.id,
                    filename=args.file.name,
                    data=args.file.read_bytes(),
                )
                action = "attached" if created else "already attached"
                print(f"{action} {row.filename} sha256={row.sha256[:12]}")
                return 0

            rows = service.list(ctx, task.id)
            if not rows:
                print(f"no evidence for {task.code}")
                return 0
            args.out.mkdir(parents=True, exist_ok=True)
            for row in rows:
                name = Path(row.filename).name or "evidence.bin"
                target = args.out / name
                if target.exists():
                    target = args.out / f"{row.id[:8]}-{name}"
                target.write_bytes(service.download(ctx, row.id)[1])
            print(f"exported {len(rows)} files to {args.out}")
            return 0
    finally:
        engine.dispose()


def cmd_report(args, settings: Settings) -> int:
    engine, factory = _open(settings)
    try:
        with factory() as db:
            ctx = _cli_ctx(_operating_user(db))
            engagement = db.execute(
                select(Engagement).where(Engagement.code == args.engagement)
            ).scalar_one_or_none()
            if engagement is None:
                print(f"error: engagement not found: {args.engagement}", file=sys.stderr)
                return 2
            assessment_id = None
            if args.assessment:
                assessment = db.execute(
                    select(RiskAssessment).where(
                        RiskAssessment.engagement_id == engagement.id,
                        RiskAssessment.code == args.assessment,
                    )
                ).scalar_one_or_none()
                if assessment is None:
                    print(
                        f"error: assessment not found: {args.assessment}",
                        file=sys.stderr,
                    )
                    return 2
                assessment_id = assessment.id
            sections = [item.strip() for item in args.sections.split(",") if item.strip()]
            row = ReportService(db).generate(
                ctx,
                engagement.id,
                assessment_id=assessment_id,
                title=args.title,
                format=args.format,
                sections=sections or None,
                ip="cli",
                user_agent="aegis-cli",
            )
            if args.out:
                args.out.write_text(row.content, encoding="utf-8")
            print(
                f"generated {row.code} {row.format} "
                f"sha256={row.content_sha256[:12]} bytes={len(row.content.encode('utf-8'))}"
            )
            if args.out:
                print(f"written to {args.out}")
            return 0
    finally:
        engine.dispose()


def cmd_backup(args, settings: Settings) -> int:
    result = create_backup(settings, args.out)
    print(f"database: {result['database']}")
    print(f"evidence: {result['evidence']} ({result['evidence_files']} files)")
    print(f"tables:   {len(result['tables'])}")
    return 0


def cmd_restore(args, settings: Settings) -> int:
    result = restore_backup(settings, args.source, force=args.force)
    engine = create_db_engine(settings)
    applied = run_migrations(engine)
    status = schema_status(engine)
    engine.dispose()
    print(f"restored database: {result['database']}")
    print(f"restored evidence: {result['evidence']}")
    print(f"schema:            {status['current']}/{status['latest']}")
    if applied:
        for migration in applied:
            print(f"applied:           v{migration.version} {migration.name}")
    return 0


def cmd_export(args, settings: Settings) -> int:
    engine, factory = _open(settings)
    try:
        with factory() as db:
            result = export_bundle(settings, db, args.out)
    finally:
        engine.dispose()
    print(f"written:  {result['path']}")
    print(f"evidence: {result['evidence']} ({result['evidence_files']} files)")
    print(f"tables:   {len(result['tables'])}")
    return 0


def cmd_diagnose(args, settings: Settings) -> int:
    engine = create_db_engine(settings)
    factory = create_session_factory(engine)
    try:
        with factory() as db:
            result = run_diagnostics(settings, db)
    finally:
        engine.dispose()
    for check in result["checks"]:
        print(f"{check['status']:<5}{check['name']:<14}{check['detail']}")
    print("healthy" if result["healthy"] else "issues found")
    return 0 if result["healthy"] else 1


def _task_by_code(db, engagement_id: str, code: str) -> RemediationTask | None:
    return db.execute(
        select(RemediationTask).where(
            RemediationTask.engagement_id == engagement_id,
            RemediationTask.code == code,
        )
    ).scalar_one_or_none()


def _operating_user(db) -> User:
    """CLI actions need an actor; use the oldest active administrator."""
    admin = db.execute(
        select(User)
        .where(User.role == "admin", User.is_active.is_(True))
        .order_by(User.created_at.asc())
    ).scalars().first()
    if admin is None:
        raise NotFound("no active administrator; run create-admin first")
    return admin


def _csv_cell(value: object) -> str:
    text = "" if value is None else str(value)
    if any(char in text for char in ',"\n'):
        return '"' + text.replace('"', '""') + '"'
    return text


COMMANDS = {
    "init": cmd_init,
    "create-admin": cmd_create_admin,
    "create-user": cmd_create_user,
    "serve": cmd_serve,
    "status": cmd_status,
    "seed-demo": cmd_seed_demo,
    "prune-sessions": cmd_prune_sessions,
    "assets": cmd_assets,
    "risks": cmd_risks,
    "controls": cmd_controls,
    "soa": cmd_soa,
    "remediation": cmd_remediation,
    "evidence": cmd_evidence,
    "report": cmd_report,
    "backup": cmd_backup,
    "restore": cmd_restore,
    "export": cmd_export,
    "diagnose": cmd_diagnose,
}


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        settings = _settings(args)
        command = COMMANDS[args.command]
        if args.command in {"init", "status"}:
            return command(settings)
        return command(args, settings)
    except (ConfigError, AppError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
