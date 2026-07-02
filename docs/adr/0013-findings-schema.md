# Findings Schema:多引擎 finding 入库 + AI verdict 历史 + 生命周期

## Status

Accepted (2026-06-15)

## Context

ADR-0012 锁定了"多引擎扫描 → AI 后处理 → 输出"三层架构和多个引擎并行写库的约定。但 **finding 数据怎么存** 还没决定，是 ADR-0012 优先级清单第 1 件:

> "Findings 统一 schema + 表 — 没这个其他都没地方放"

Semgrep、CodeQL、CVE 扫描、Secrets 扫描、IaC 扫描、AI + AgentSkills 都要往同一张表写。AI 后处理要从这张表读 finding + 写 verdict。GitLab Issue 输出要把 finding 推过去。

涉及的设计点:
- 多引擎报同一漏洞:几行？怎么 dedup？
- 同 finding 跨多次扫描:行号挪了算不算同一个？
- AI 判定 verdict 怎么版本化（prompt 演进 / 模型升级 / 重判历史）
- finding 在工单流里的状态（新 / 处理中 / 已关 / 已压制 / …）
- 跨服务 / 跨 SHA 的演进追踪

设计目标:
- **引擎独立性**:任何引擎单独失败不影响别人；新引擎接入零协调
- **演进容忍**:dedup 公式 / verdict prompt / 状态机都能改而不破坏已有数据
- **审计 trail**:所有 AI 判定 + 人工操作可追溯
- **跨 DB 移植**:SQLite（测试） + PostgreSQL（生产）行为一致
- **可观测**:能查"打开的 high 严重度有哪些"、"AI 判 false_positive 但状态还 open 的"、"近 7 天新出现的"

## Decision

### 1. 跨引擎融合:per-engine 行 + 可选 `finding_group_id`（Q1）

每个 (engine, finding) 一行入库:Semgrep 和 CodeQL 报同一漏洞 → 两行。

行上挂一个 nullable `finding_group_id` 字段。**Phase 1 始终为 NULL** — 不实现融合 worker。Phase 2 接 ≥ 2 引擎后再写 worker，初始规则简单（同 service + 同 file + 同 line ± 3 + 同 CWE → 同 group），算法可独立演进。

不选"写入时合并"是因为模糊匹配"什么是同一 finding"永远调不准；不选"包含 SHA 每次新行"是因为行数爆炸 + 历史用 `first_seen` / `last_seen` 跟踪就够。

### 2. Dedup:合成 `dedup_key` 字段 + Python 侧算（Q2）

```python
def compute_dedup_key(f) -> str:
    return "|".join([
        f.service_name,
        f.engine,
        f.rule_id,
        f.file_path or "-",
        str(f.line_number) if f.line_number is not None else "-",
    ])
```

`UNIQUE (dedup_key)`。同 finding 跨多次扫描 → update `last_seen_at` / `last_seen_sha`。

为什么用合成 key 而不是自然 UNIQUE:
- SQLite 和 Postgres 对 NULL 在 UNIQUE 里行为不一致，合成 key 把 NULL 统一替换为 `"-"`
- CVE 类 finding `file_path="pom.xml"` / `line_number=None` 自然适配
- dedup 公式想改:改 `compute_dedup_key()` 函数 + 一次性 migration 重算，不动 schema

### 3. AI verdict:独立 `finding_verdicts` 表 1:N + `is_current`（Q3）

一个 finding 可以有 N 个 verdict（多模型、多 prompt 版本、多 layer），每条 verdict 不可变。

ADR-0012 明确两层 AI（扫描层 + 后处理层），同一 finding 自带 2 个 verdict 是结构性需求。

字段:
```
finding_id, verdict, confidence, reasoning, fix_suggestion,
layer ("scan" | "post_process" | "human"),
model, prompt_version,
is_current BOOLEAN, created_at
```

`is_current` 单 finding 内最多一条 true（应用层保证，PG 支持 partial unique index）。

"current verdict" 查 `WHERE is_current=true`；演进历史不过滤；按模型对比 `GROUP BY model`。

人工覆盖也走这张表，`layer="human"`，统一 audit trail。

### 4. 生命周期:open/closed + closed_reason 分类法（Q4）

`status` 二态:`"open"` / `"closed"`。

关闭时必填 `closed_reason`，可选值:
- `fixed` — 代码改了 / 不再被引擎报
- `suppressed` — 已知误报，明确压制
- `wontfix` — 是真问题但业务不修
- `auto_stale` — 长期未出现自动关闭（Phase 2 background job 填）
- `duplicate` — 跟 finding_group_id 内其他行重复

附带 `closed_at` / `closed_by` / `closed_note` 给 audit trail。`closed_by` 可填 `"ai"` / GitLab 用户名 / `"auto"`。

不选"single rich enum (new/triaged/fixed/stale/suppressed/wontfix)" 是因为状态多 → 转换关系细 → 状态机膨胀 → bug 多。`open`/`closed` + 理由分类法是 GitHub / Jira / Snyk / Semgrep Cloud 行业惯例，心智模型零成本。

### 5. AI verdict 和 status 是两个独立维度

允许的组合（不互相约束）:

| verdict | status | 含义 |
|---|---|---|
| true_positive | open | 真问题，待修 |
| true_positive | closed (fixed) | 真问题，已修 |
| true_positive | closed (wontfix) | 真问题，业务不修 |
| false_positive | open | AI 判假但还没确认 |
| false_positive | closed (suppressed) | 假阳性已压制 |
| needs_review | open | AI 拿不准，等人审 |

写入逻辑也独立:
- 扫描发现 finding → 写 finding 行（默认 status=open）
- AI 后处理 → 写 verdict（不动 status）
- 用户决定关:写 status + closed_reason，可同时写一条 human verdict

### 6. 外部集成

`findings.external_issue_url` 列存对应 GitLab Issue。**Phase 1 只填**;Phase 2 双向同步（Issue 关闭 → finding closed_reason="fixed"）。

### 7. raw_output JSONB 兜底

引擎特定字段（taint flow path / code snippet / SARIF region 详情 / Trivy 的 CVSS vector 子结构）一律塞 `raw_output JSONB`。schema 不为每个引擎加列。

### 8. Phase 1 不实现的事（明确列出）

- **跨引擎融合 worker**:`finding_group_id` 字段留着，写入逻辑一律 NULL。等接 ≥ 2 引擎后写 Phase 2 worker。
- **auto_stale background job**:`closed_reason="auto_stale"` 字段留着，定时清理留 Phase 2。
- **GitLab Issue 反向同步**:`external_issue_url` 字段留着，webhook listener 留 Phase 2。
- **HITL 评审 UI**:数据基础齐了，UI/界面留 Phase 2。
- **跨服务 finding 关联**:跨服务调用链路上的 finding 关联，留 ADR-0005 跨服务模型完整后再设计。

## Consequences

### 好处

- 引擎独立写入，新引擎接入只需输出统一 finding 字段就行
- AI verdict 历史完整保留，prompt / 模型演进时能对比效果
- dedup 公式 / 状态语义都可以演进而不破坏数据
- 合成 dedup_key 跨 SQLite/PG 行为一致，测试和生产对齐
- raw_output JSONB 让引擎特定数据有地方存，不污染主 schema
- open/closed + reason 的状态模型简单可推理，跟 GitHub Issue 一致

### 代价

- per-engine 行 → 同漏洞多行，dashboard count 需要 group_by
- 1:N verdict 表 → 查 finding+current verdict 要 JOIN（perf 暂时无忧）
- `finding_group_id` Phase 1 是空字段，存在但没用 — 容易让初看的人困惑
- Python 侧算 dedup_key → 不能在 DB 直接 INSERT … ON CONFLICT 用自然字段，多一步查询

### 不做的事

- **不**在 finding 表反范式 verdict 字段（c 方案）— 早期优化没必要
- **不**写入时做跨引擎模糊合并（b Q1 方案）— 数据污染不可逆
- **不**用单 rich enum 表达 status — 状态机膨胀
- **不**对 closed_reason 做严格 enum（DB 层）— 用 TEXT 留扩展空间，应用层验证

## Related

- [ADR-0010 数据库与 Schema](0010-database-and-schema.md)
- [ADR-0011 业务知识入库 CLAUDE.md](0011-business-knowledge-via-claude-md.md)
- [ADR-0012 多引擎扫描架构](0012-multi-engine-scan-architecture.md)
