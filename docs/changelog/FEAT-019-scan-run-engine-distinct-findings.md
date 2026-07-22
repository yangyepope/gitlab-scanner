# 逐引擎明细「发现」列区分原始/去重(engine distinct findings)

- **编号:** FEAT-019
- **日期:** 2026-07-08
- **状态:** 已完成
- **类型:** 新功能(对 FEAT-011 逐引擎明细的口径增强)
- **关联 PR / Issue:** —

## 需求背景

扫描详情页「逐引擎明细」(FEAT-011)的「发现」列显示 `ScanEngineRunRow.findings_count`
= `len(result.findings)`,即引擎本次**原始产出条数**。而 AI 引擎按 plan(接口×检测类别)
并发扫、跨 plan **不去重**累加,多个 plan 命中同一处漏洞会各记一条。于是出现:明细页
`ai_sonnet 发现 15`,但 Findings 标签同批次 pill 只有 `1 条`——用户误以为数量对不上。

实际是两个口径:明细列是**去重前**原始命中,Findings/批次 pill 是按 `dedup_key`
(`service|engine|rule|file|line`)算的**去重后 distinct**(FEAT-013 的 `finding_scan_runs`
观测表)。线上 run 40 实测:ai_sonnet 原始 15 → 去重 1;TrivyEngine 原始 562 → 去重 301。

用户确认:「发现」列**两个数都显示**(原始反映引擎产出量/成本,去重反映真实漏洞数)。

## 讨论过程

- **去重数怎么算?** 复用 FEAT-013 的 `finding_scan_runs` 观测表:
  `finding_scan_runs JOIN findings GROUP BY findings.engine` 直接给出本次每引擎去重后
  distinct,与 Findings 批次 pill 完全同源,不引入第二份可能对不上的真相。
- **engine 命名双轨怎么处理?** `ScanEngineRunRow.engine_name`:工具引擎存**类名**
  (`TrivyEngine`,因工具引擎类无 `engine_name` 属性 → fallback `type(engine).__name__`),
  AI 引擎存**短名**(`ai_sonnet`);而 `FindingRow.engine` 一律短名。故聚合结果(键=短名)
  回填明细行(键=engine_name)时,工具引擎需一层「类名→短名」映射;AI 短名走 `.get(x,x)`
  恒等 fallback;`finding_review`/`risk_classify` 伪引擎无对应 finding → distinct=None。
- **要不要把工具引擎的 engine_name 也改成短名以免映射?** 不改。那会连带动 resume 键
  `engines_completed`、唯一约束 `uq_scan_engine_run_unique` 与存量数据对齐,属独立 breaking,
  不夹带进本需求。映射用 `.__name__` 从引擎注册表派生,类改名自动同步,仅新增工具引擎需补一行
  (有 tripwire 测试兜底)。
- **要不要写入期存列 + 回填?** 不要。纯读实时聚合已完全够用,零迁移、不碰写入/resume 路径。

## 技术实现

- `app/api/routes/admin.py`:
  - `EngineRunDetail` 加 `distinct_findings: int | None = None`。
  - 模块级 `_ENGINE_SHORT_BY_RUN_NAME`:从 `app.services.engines` 导出的 6 个工具引擎类
    (`.__name__`)+ `*_ENGINE_NAME` 常量派生的「类名→短名」映射。
  - `get_scan_run`:`eng_rows` 之后补一条 `finding_scan_runs JOIN findings GROUP BY
    findings.engine WHERE scan_run_id=:id` 聚合;构造每行时
    `distinct_findings = distinct_by_short.get(_ENGINE_SHORT_BY_RUN_NAME.get(engine_name, engine_name))`。
- security-platform 前端(透传链裸 dict,后端无需改):
  - `frontend/src/security/api.ts` `EngineRun` 加 `distinct_findings: number | null`。
  - `frontend/src/security/ScanRunDetailPanel.tsx`:表头「发现」→「发现(原始/去重)」,
    单元格 `{e.findings} / {e.distinct_findings ?? "—"}`(去重位弱化色,伪引擎渲染 —)。

## 验证方式

```bash
cd backend && pytest app/tests/api/test_admin.py -q   # 48 passed
# 关键新增:test_get_scan_run_detail_distinct_vs_raw(ai_sonnet 15/1、TrivyEngine 类名→trivy 5/2、
#          finding_review distinct=None)、test_engine_short_name_map_covers_tool_engines(tripwire)
```

线上(Postgres,aam-parent run 40)重建镜像后打接口:
`GET /api/admin/services/aam-parent/scan-runs/40` → `ai_sonnet` findings=15 / distinct_findings=1,
`TrivyEngine` 562/301、`DependencyCheckEngine` 278/278、`finding_review` distinct=None。
去重值与 Findings chip(trivy 301 / dependency_check 278 …)完全一致,证明同源。
