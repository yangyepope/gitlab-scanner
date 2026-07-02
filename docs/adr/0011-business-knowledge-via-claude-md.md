# 项目业务知识入库：开发同事手写的 md 文档

## Status

Accepted (2026-06-14)

## Context

到 Phase 4A 为止，扫描器对每个服务能拿到的"项目知识"全部是 AI 自动提取的:

- Spring extractor：接口 path / method / handler，含 `@Operation` 或 Javadoc 业务描述
- Feign extractor：出站接口契约 + 类级业务描述

这些是**结构化数据**，但**缺乏更高层的业务上下文**:

- 项目特有的领域词汇（"PEP" / "CIBA" / "Subject Association" / "Principal" / "TGT"…）
- 服务的总体职责、关键设计、安全约定
- **已知的误报场景**（"看到 X 这种代码别报，是合规设计"——对降噪最有效）
- 模块在系统中的位置与上下游约定

让 AI 从源码归纳这些是有可能，但:

1. AI 推断领域含义容易幻觉（"PEP" 它可能猜成 "Policy Enforcement Point"，也可能猜成完全不相关的东西）
2. 每次扫描都让 AI 重新归纳，token 成本随接口数线性上涨
3. 真正知道业务的是**开发同事自己**，不是 AI

更好的方案是让开发同事用 **md 文档**把这些项目知识手写下来，跟代码一起版本化，扫描时由系统摄入并喂给 AI 当上下文。

## Decision

### md 存放约定 = `CLAUDE.md` + 可选的 `docs/ai/**/*.md` + AI 兜底分类

**强约定（必摄入）:**
- `<service-root>/CLAUDE.md`
- `<service-root>/docs/ai/**/*.md`

**`<service-root>` 由 manifest 的 `service.path_in_repo` 解析**:
- multi-repo：仓库根（`path_in_repo = "."`）
- monorepo：服务子目录（`path_in_repo = "services/tap"` 等）
- hybrid：同上

**AI 兜底（补漏）:**

扫描仓库里所有**非约定**的 `.md`，AI 跑一遍轻量分类（枚举:`ai_context | user_doc | ops_doc | skip`），只摄入 `ai_context`。开发同事忘了放约定位置 / 文件名不一也能被捞到。

理由:`CLAUDE.md` 是业界（Claude Code / Cursor 等）已经在用的约定，开发同事熟悉成本低；位置统一，提取器一行 glob 就能找到；不污染人类读的 README。

### 整服务 dump（不做向量 RAG）

AI 工作时通过 **`build_ai_context(service, sha, interface_id)`** 取上下文，单次构成:

- 当前服务的**所有 md 文档**（按 path 顺序拼接，含 source 信息）
- 当前接口的结构化元数据（path / http_method / handler）
- 当前接口的出站调用（如有）
- **跨服务 finding** 时，对端服务的 md 也一并 dump

Token 预算:单服务 md 总量预计 5-30K tokens，多数情况下 <30K。**超过 30K 的服务自动 truncate + warning log**（不直接拒绝，避免阻塞扫描）。

不做向量 RAG 的理由:
- 单服务 md 体量在 Claude 200K context 窗口内宽裕
- 决定论 + 可审计:同 SHA 同 service 永远 dump 同一份内容，出问题可精确复现
- 避免基础设施开销（pgvector / 向量服务 / embedding 模型选型 / 相似度阈值）
- 向量检索在短结构化业务文档上常常翻车（语义相似 ≠ 业务相关）

什么时候应该升级到 RAG?
- 单服务 md 涨到 50K+ tokens，且 AI 后处理对成本敏感
- 出现"跨多服务大规模 finding 综合判定"的场景，需要更精细的检索

### 入库 schema

```sql
CREATE TABLE service_knowledge_docs (
  id                          SERIAL PRIMARY KEY,
  service_name                TEXT NOT NULL,
  sha                         TEXT NOT NULL,
  doc_path                    TEXT NOT NULL,        -- "CLAUDE.md" / "docs/ai/security.md"
  content                     TEXT NOT NULL,
  content_hash                CHAR(64) NOT NULL,    -- SHA-256, 缓存命中用
  source                      TEXT NOT NULL,        -- "convention" | "ai_detected"
  classification_reason       TEXT,                 -- 仅 ai_detected 填，审计用
  classifier_prompt_version   TEXT,                 -- 分类器 prompt 改了→缓存失效
  classification_failed       BOOLEAN NOT NULL DEFAULT FALSE,
  created_at                  TIMESTAMP NOT NULL DEFAULT NOW(),
  UNIQUE (service_name, sha, doc_path)
);

CREATE INDEX idx_knowledge_service_sha ON service_knowledge_docs(service_name, sha);
```

**每 SHA 一份独立副本**(G1):不主动清理，让历史 SHA 可重现重扫；SHA / 服务退役时一起清。
**写库幂等**(G2):`ON CONFLICT (service, sha, doc_path) DO NOTHING`；content_hash 一样跳过 AI 分类。
**分类器版本化**(G3):`classifier_prompt_version` 字段;prompt 改了，相同 content_hash 也会重跑分类。

### AI 分类器失败语义

- fallback = **skip**（保守：宁可漏摄入，不污染上下文）
- 失败时:写 warning log + DB `classification_failed=true`，方便观测和事后重跑
- 调用模型用便宜档（如 Haiku），固定 JSON schema 输出

### 推荐的 md 内部结构（不强制）

提供 template `backend/docs/CLAUDE-md-template.md`，包含 5 个推荐章节:

1. **服务概览** — 一段话讲服务是干啥的
2. **关键业务概念** — 项目特有词汇的定义表
3. **数据模型 / 敏感字段** — 哪些表/列有 PII / 凭据
4. **安全设计** — 关键安全不变量、信任边界
5. **已知误报场景** — "看到 X 别报，是合规设计"（对降噪最有效）

**模板里明确警告:CLAUDE.md 不写凭据 / 客户名 / 内部 IP**。Phase 1 不上 secrets scanner，靠文档约定 + code review 防误写。

### 流水线位置

```
webhook → ScanCoordinator queue → worker:
   1. 拉源码（已有）
   2. 跑 SpringExtractor / FeignExtractor（已有）
   3. **跑 md 发现器（约定路径 + AI 兜底分类）**          ← 本 ADR 新增
   4. 写库 service_knowledge_docs
   5. [Phase 5+]：SAST + AI 后处理（用 build_ai_context() 取上下文）
```

md 发现器跑在 worker 内同步执行（AI 分类器调用是少数情况，并发可控），失败不阻塞整个扫描。

## Consequences

### 好处

- 项目领域知识由开发同事真正定义，不靠 AI 猜
- 知识跟代码一起版本化，SHA-level 重现性强
- 整服务 dump 简单可观测，没新基础设施
- 兜底分类器避免"开发同事忘约定就丢知识"
- prompt 版本化让 AI 决策有可追溯性

### 代价

- 推广成本:开发同事要写 CLAUDE.md，培训 + 模板
- 服务没写 CLAUDE.md → 扫描质量降级（Phase 2 加 coverage metric 监控）
- AI 兜底分类每个非约定 md 一次调用（用 cheap 模型 + 缓存，可控）

### 不做的事

- **不**自动生成 CLAUDE.md（违背"开发同事是真理来源"原则）
- **不**做向量 RAG（Phase 1 体量内多余）
- **不**做 secrets scanning（Phase 1 范围之外，靠模板警告 + code review）
- **不**做 per-interface 结构化字段（business_summary / op_type / sensitivity 等）的 AI 推断（推迟到 Phase 后续，看下游需求）
- **不**做全局 / 跨服务 md（Phase 1 不进表;Phase 2 通过 manifest YAML 加 `system_overview_md_url` 字段单独引用）

## Related

- [ADR-0001 多 repo / monorepo 支持](0001-support-both-multirepo-and-monorepo-layouts.md)
- [ADR-0004 扫描架构](0004-scan-architecture-semgrep-codeql-plus-ai.md)
- [ADR-0010 数据库与 Schema](0010-database-and-schema.md)
