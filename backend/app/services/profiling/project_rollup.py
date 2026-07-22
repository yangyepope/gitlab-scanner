"""项目级系统画像 rollup —— 把一个项目下所有服务的画像聚成一页。

区别于单服务画像(ServiceSystemProfileRow):这是**实时聚合**,不落表。
汇总:技术栈(跨服务并集)/ 服务清单(框架/接口/风险/findings)/ 跨服务调用拓扑 /
项目级暴露面 · 风险 · 渗透视角。每服务的框架/渗透优先取其已生成的画像,缺画像时
从 interfaces/findings 实时兜底,保证未画像的服务也有基本统计。
"""
from __future__ import annotations

from collections import Counter

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    CrossServiceLinkRow,
    FindingRow,
    ServiceInterfaceRow,
    ServiceOutboundCallRow,
    ServiceRecordRow,
    ServiceSystemProfileRow,
)
from app.services.profiling.aggregate import _INJECTION_CWES

_SENSITIVE = {"user-data", "financial", "admin"}
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


async def build_project_rollup(session: AsyncSession, *, project: str) -> dict:
    # ── 服务清单:优先 ServiceRecordRow(项目内所有已配置服务),兜底用
    # interfaces 里出现过的 service_name(覆盖只扫过没登记的)。
    svc_rows = list((await session.scalars(
        select(ServiceRecordRow).where(ServiceRecordRow.project == project)
    )).all())
    svc_meta = {r.name: r for r in svc_rows}

    interfaces = list((await session.scalars(
        select(ServiceInterfaceRow).where(ServiceInterfaceRow.project == project)
    )).all())
    findings = list((await session.scalars(
        select(FindingRow).where(
            FindingRow.project == project, FindingRow.status == "open",
        )
    )).all())
    profiles = list((await session.scalars(
        select(ServiceSystemProfileRow).where(
            ServiceSystemProfileRow.project == project,
        )
    )).all())
    # 每服务取最新画像
    latest_profile: dict[str, ServiceSystemProfileRow] = {}
    for p in profiles:
        cur = latest_profile.get(p.service_name)
        if cur is None or p.generated_at > cur.generated_at:
            latest_profile[p.service_name] = p

    # 所有服务名(登记的 + 有接口的 + 有画像的)
    names = set(svc_meta) | {i.service_name for i in interfaces} | set(latest_profile)

    # ── 按服务分桶 ────────────────────────────────────────────────
    ifaces_by_svc: dict[str, list[ServiceInterfaceRow]] = {}
    for i in interfaces:
        ifaces_by_svc.setdefault(i.service_name, []).append(i)
    open_by_svc: Counter[str] = Counter(f.service_name for f in findings)

    services: list[dict] = []
    frameworks: Counter[str] = Counter()
    languages: Counter[str] = Counter()
    proj_by_risk: Counter[str] = Counter()
    total_endpoints = 0
    sensitive_total = 0

    for name in sorted(names):
        rec = svc_meta.get(name)
        prof = latest_profile.get(name)
        svc_ifaces = ifaces_by_svc.get(name, [])
        by_risk: Counter[str] = Counter()
        for i in svc_ifaces:
            by_risk[i.risk_level or "unclassified"] += 1
            if i.sensitivity in _SENSITIVE:
                sensitive_total += 1
        total_endpoints += len(svc_ifaces)
        proj_by_risk.update(by_risk)

        # 框架:优先画像里的派生结果,缺则用 manifest 登记值
        fw = (prof.framework if prof else None) or {}
        framework = fw.get("framework") or (rec.framework if rec else None)
        fw_ver = fw.get("framework_version")
        if framework:
            frameworks[framework] += 1
        lang = fw.get("primary_language") or _rec_language(rec)
        if lang:
            languages[lang] += 1

        services.append({
            "name": name,
            "framework": framework,
            "framework_version": fw_ver,
            "language": lang,
            "endpoint_count": len(svc_ifaces),
            "by_risk": dict(by_risk),
            "open_findings": open_by_svc.get(name, 0),
            "has_profile": prof is not None,
        })

    # ── 风险聚合 ──────────────────────────────────────────────────
    by_severity: Counter[str] = Counter()
    inj_by_cwe: dict[str, list[int]] = {}
    for f in findings:
        by_severity[(f.severity or "INFO").upper()] += 1
        if f.cwe_id in _INJECTION_CWES:
            inj_by_cwe.setdefault(f.cwe_id, []).append(f.id)
    injection = [
        {"cwe": c, "label": _INJECTION_CWES[c], "count": len(ids),
         "finding_ids": ids[:20]}
        for c, ids in sorted(inj_by_cwe.items(), key=lambda kv: -len(kv[1]))
    ]

    # ── 跨服务拓扑:outbound(caller)→ cross_service_link → target interface(callee)
    outbound = {
        o.id: o for o in (await session.scalars(
            select(ServiceOutboundCallRow).where(
                ServiceOutboundCallRow.project == project,
            )
        )).all()
    }
    iface_svc = {i.id: i.service_name for i in interfaces}
    links = list((await session.scalars(
        select(CrossServiceLinkRow).where(
            CrossServiceLinkRow.outbound_call_id.in_(list(outbound)) if outbound else False
        )
    )).all()) if outbound else []
    edge_ctr: Counter[tuple[str, str]] = Counter()
    for lk in links:
        o = outbound.get(lk.outbound_call_id)
        callee = iface_svc.get(lk.target_interface_id)
        if o and callee and o.service_name != callee:
            edge_ctr[(o.service_name, callee)] += 1
    edges = [
        {"from": a, "to": b, "calls": n}
        for (a, b), n in sorted(edge_ctr.items(), key=lambda kv: -kv[1])
    ]

    # ── 项目级渗透视角:并集 top 入口点 + 信任边界(取自各服务画像 recon)
    entry_points: list[dict] = []
    boundaries: dict[str, dict] = {}
    for name, prof in latest_profile.items():
        rc = prof.recon or {}
        for ep in (rc.get("entry_points") or []):
            entry_points.append({**ep, "service": name})
        for b in (rc.get("trust_boundaries") or []):
            boundaries.setdefault(b.get("name"), b)
    entry_points.sort(key=lambda e: (e.get("risk") != "P0", e.get("service", "")))

    return {
        "project": project,
        "service_count": len(names),
        "profiled_count": len(latest_profile),
        "tech_stack": {
            "frameworks": [{"name": k, "services": v} for k, v in frameworks.most_common()],
            "languages": [{"name": k, "services": v} for k, v in languages.most_common()],
        },
        "surface": {
            "total_endpoints": total_endpoints,
            "by_risk": dict(proj_by_risk),
            "sensitive_endpoints": sensitive_total,
        },
        "risks": {
            "open_total": len(findings),
            "by_severity": dict(by_severity),
            "injection_candidates": injection,
        },
        "flow": {"cross_service_edges": edges},
        "recon": {
            "entry_points": entry_points[:50],
            "trust_boundaries": list(boundaries.values()),
            "not_derivable_from_code": [
                "外部可达性(ingress/安全组)",
                "运行时鉴权是否真正挂载",
            ],
        },
        "services": services,
    }


def _rec_language(rec: ServiceRecordRow | None) -> str | None:
    if rec is None:
        return None
    lang = rec.language
    if isinstance(lang, str):
        return lang
    if isinstance(lang, list) and lang:
        return lang[0]
    return None
