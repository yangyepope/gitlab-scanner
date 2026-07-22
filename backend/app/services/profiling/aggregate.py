"""系统级聚合(读 DB,不重抽)——系统画像四维中的暴露面 / 风险 / 技术流程拓扑。

关键约束(不双轨):暴露面聚合只存 service_interfaces 的 **id 引用** + 计数;
风险聚合只存 findings 的 **id 引用** + 计数。同一条接口 / finding 的明细仍是
service_interfaces / findings 的唯一真相,前端按 id 下钻,画像里不复制它们。
"""
from __future__ import annotations

from collections import Counter

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    CrossServiceLinkRow,
    FindingGroupRow,
    FindingRow,
    ServiceFeignInterfaceRow,
    ServiceInterfaceRow,
    ServiceOutboundCallRow,
)

# 敏感度枚举里视为"敏感接口"的取值(与 risk classifier 的 ALLOWED_SENSITIVITY 对齐)。
_SENSITIVE = {"user-data", "financial", "admin"}
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_TOP_FINDINGS = 30
_MAX_OUTBOUND = 80
_MAX_FEIGN = 60

# 渗透视角:注入类 CWE → 标签。findings 命中这些 CWE 即列为注入点候选(引用 id)。
# 只列可从代码/扫描结果确证的注入族;不含需网络/部署数据才能判的项。
_INJECTION_CWES: dict[str, str] = {
    "CWE-89": "SQL 注入",
    "CWE-79": "XSS",
    "CWE-78": "OS 命令注入",
    "CWE-77": "命令注入",
    "CWE-94": "代码注入",
    "CWE-611": "XXE",
    "CWE-918": "SSRF",
    "CWE-22": "路径遍历",
    "CWE-502": "不安全反序列化",
    "CWE-90": "LDAP 注入",
    "CWE-643": "XPath 注入",
    "CWE-1336": "模板注入(SSTI)",
}
_RECON_ENTRY_LIMIT = 40


async def aggregate_surface(
    session: AsyncSession, *, service_name: str, project: str,
) -> dict:
    """暴露面:接口计数(按 risk/method)+ 敏感接口 id 引用 + feign/outbound 计数。"""
    interfaces = list((await session.scalars(
        select(ServiceInterfaceRow).where(
            ServiceInterfaceRow.service_name == service_name,
            ServiceInterfaceRow.project == project,
        )
    )).all())

    by_risk: Counter[str] = Counter()
    by_method: Counter[str] = Counter()
    sensitive_ids: list[int] = []
    admin_ids: list[int] = []
    for i in interfaces:
        by_risk[i.risk_level or "unclassified"] += 1
        by_method[(i.http_method or "ANY").upper()] += 1
        if i.sensitivity in _SENSITIVE:
            sensitive_ids.append(i.id)
        if i.op_type == "admin" or i.sensitivity == "admin":
            admin_ids.append(i.id)

    feign_count = await _count(
        session, ServiceFeignInterfaceRow, service_name, project,
    )
    outbound_count = await _count(
        session, ServiceOutboundCallRow, service_name, project,
    )

    return {
        "total_endpoints": len(interfaces),
        "by_risk": dict(by_risk),
        "by_method": dict(by_method),
        "sensitive_interface_ids": sensitive_ids,
        "admin_interface_ids": admin_ids,
        "feign_count": feign_count,
        "outbound_count": outbound_count,
    }


async def aggregate_risk(
    session: AsyncSession, *, service_name: str, project: str,
) -> dict:
    """风险点:open findings 按严重度计数 + top finding id 引用 + 主题(CWE/引擎)。"""
    findings = list((await session.scalars(
        select(FindingRow).where(
            FindingRow.service_name == service_name,
            FindingRow.project == project,
            FindingRow.status == "open",
        )
    )).all())

    by_severity: Counter[str] = Counter()
    cwe_counter: Counter[str] = Counter()
    engine_counter: Counter[str] = Counter()
    for f in findings:
        by_severity[(f.severity or "INFO").upper()] += 1
        if f.cwe_id:
            cwe_counter[f.cwe_id] += 1
        engine_counter[f.engine] += 1

    ranked = sorted(
        findings,
        key=lambda f: (_SEVERITY_ORDER.get((f.severity or "INFO").upper(), 9), -f.id),
    )
    top_ids = [f.id for f in ranked[:_TOP_FINDINGS]]

    group_count = await _count(
        session, FindingGroupRow, service_name, project,
    )

    themes = [cwe for cwe, _ in cwe_counter.most_common(8)]

    return {
        "open_total": len(findings),
        "open_by_severity": dict(by_severity),
        "top_finding_ids": top_ids,
        "themes": themes,
        "by_engine": dict(engine_counter),
        "group_count": group_count,
    }


async def aggregate_flow(
    session: AsyncSession, *, service_name: str, project: str,
) -> dict:
    """技术流程拓扑:出站调用 + 跨服务边 + feign 契约。key_flows 由 AI 合成补充。"""
    outbound = list((await session.scalars(
        select(ServiceOutboundCallRow)
        .where(
            ServiceOutboundCallRow.service_name == service_name,
            ServiceOutboundCallRow.project == project,
        )
        .order_by(ServiceOutboundCallRow.id)
        .limit(_MAX_OUTBOUND)
    )).all())
    outbound_calls = [
        {
            "host": o.target_host,
            "path": o.target_path,
            "method": o.http_method,
            "resolution": o.resolution,
        }
        for o in outbound
    ]

    # cross-service links reference outbound_call_id + target_interface_id.
    outbound_ids = [o.id for o in outbound]
    cross = []
    if outbound_ids:
        cross_rows = list((await session.scalars(
            select(CrossServiceLinkRow).where(
                CrossServiceLinkRow.outbound_call_id.in_(outbound_ids)
            )
        )).all())
        cross = [
            {
                "outbound_call_id": c.outbound_call_id,
                "target_interface_id": c.target_interface_id,
            }
            for c in cross_rows
        ]

    feign_rows = list((await session.scalars(
        select(ServiceFeignInterfaceRow)
        .where(
            ServiceFeignInterfaceRow.service_name == service_name,
            ServiceFeignInterfaceRow.project == project,
        )
        .limit(_MAX_FEIGN)
    )).all())
    feign = [
        {
            "interface_fqn": fr.interface_fqn,
            "target_service": fr.target_service,
            "base_url": fr.base_url,
        }
        for fr in feign_rows
    ]

    return {
        "outbound": outbound_calls,
        "cross_service": cross,
        "feign": feign,
        "key_flows": [],  # filled by synth.py (AI)
    }


async def aggregate_recon(
    session: AsyncSession, *, service_name: str, project: str,
) -> dict:
    """渗透视角(recon):从确定性数据派生渗透打底的三块——
      - entry_points:  P0/P1 接口 = 优先攻击入口(引用接口 id)。
      - trust_boundaries: 出站 host + Feign 目标 = 该服务信任/依赖的外部边界。
      - injection_candidates: 命中注入类 CWE 的 open findings,按 CWE 归类(引用 id)。
    只列可从代码/扫描结果确证的项;网络可达性(外部 vs 内网)需部署数据,不在此。
    """
    interfaces = list((await session.scalars(
        select(ServiceInterfaceRow).where(
            ServiceInterfaceRow.service_name == service_name,
            ServiceInterfaceRow.project == project,
            ServiceInterfaceRow.risk_level.in_(("P0", "P1")),
        )
    )).all())
    interfaces.sort(key=lambda i: (i.risk_level != "P0", i.id))
    entry_points = [
        {
            "interface_id": i.id,
            "method": i.http_method,
            "path": i.path,
            "risk": i.risk_level,
            "sensitivity": i.sensitivity,
        }
        for i in interfaces[:_RECON_ENTRY_LIMIT]
    ]

    outbound = list((await session.scalars(
        select(ServiceOutboundCallRow).where(
            ServiceOutboundCallRow.service_name == service_name,
            ServiceOutboundCallRow.project == project,
        )
    )).all())
    feign = list((await session.scalars(
        select(ServiceFeignInterfaceRow).where(
            ServiceFeignInterfaceRow.service_name == service_name,
            ServiceFeignInterfaceRow.project == project,
        )
    )).all())
    boundaries: dict[str, dict] = {}
    for o in outbound:
        if o.target_host:
            boundaries.setdefault(
                o.target_host, {"name": o.target_host, "kind": "http"},
            )
    for f in feign:
        tgt = f.target_service or f.interface_fqn
        boundaries.setdefault(tgt, {"name": tgt, "kind": "feign"})

    inj_rows = list((await session.scalars(
        select(FindingRow).where(
            FindingRow.service_name == service_name,
            FindingRow.project == project,
            FindingRow.status == "open",
            FindingRow.cwe_id.in_(tuple(_INJECTION_CWES)),
        )
    )).all())
    inj_by_cwe: dict[str, list[int]] = {}
    for f in inj_rows:
        inj_by_cwe.setdefault(f.cwe_id, []).append(f.id)
    injection_candidates = [
        {
            "cwe": cwe,
            "label": _INJECTION_CWES[cwe],
            "finding_ids": ids,
            "count": len(ids),
        }
        for cwe, ids in sorted(inj_by_cwe.items(), key=lambda kv: -len(kv[1]))
    ]

    return {
        "entry_points": entry_points,
        "trust_boundaries": list(boundaries.values()),
        "injection_candidates": injection_candidates,
        # 明确记录:代码侧无法判定的项留给主机/部署侧,不臆造。
        "not_derivable_from_code": [
            "外部可达性(ingress/安全组)",
            "运行时鉴权是否真正挂载",
        ],
    }


async def _count(session: AsyncSession, model, service_name: str, project: str) -> int:
    rows = (await session.scalars(
        select(model.id).where(
            model.service_name == service_name,
            model.project == project,
        )
    )).all()
    return len(rows)
