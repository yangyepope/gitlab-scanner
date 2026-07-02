# 多引擎扫描架构 + AgentSkills 双层接入 + 其他集成位置约定

## Status

Accepted (2026-06-15)

**最终架构定稿**:[ADR-0015](0015-final-scan-architecture.md) 把多引擎架构最终定稿，包括把 CodeQL 优先级回升到 P0(图谱必需) + AI 升级为 per-interface scope 扫描。

**部分修订**:本 ADR 的"集成优先级"(§6) 已被 [ADR-0014](0014-ai-as-primary-scan-engine.md) 修订;ADR-0014 又被 ADR-0015 进一步修订。其余 ADR-0012 内容（三层架构、引擎接入约定、AgentSkills 双层接入）仍然有效。

**修订**:本 ADR 修订 [ADR-0004](0004-scan-architecture-semgrep-codeql-plus-ai.md) 关于 "AI 不直接对源码做 SAST 检测" 的条款。其余 ADR-0004 内容仍然有效。

## Context

到目前为止扫描器完成了数据平面:

- 拉源码 / 提取器（Spring 入站 + Feign 出站 + raw description）
- 业务知识入库（CLAUDE.md + docs/ai/）
- `build_ai_context()` 给 AI 取上下文
- RealScanner 把这些串成 ScannerFn

**还没接入任何 finding 生产者**:Semgrep / CodeQL 在 ADR-0004 里规划过但没建。`build_ai_context()` 现在没消费者。

接下来要做的事情很多 — Semgrep 接入、CodeQL 接入、CVE 扫描、secrets 扫描、IaC 扫描、AgentSkills（社区 754-skill 库）、AI 后处理 … 如果每件事各自决定接入位置，**架构会碎片化**。需要把"什么东西放在哪一层"的总规约定下来。

ADR-0004 的核心架构是合理的:**确定性引擎扫，AI 后处理**。但它有一个隐含假设需要修订:

> "不让 AI 充当扫描器本身（AI 不直接对源码做 SAST 检测）"

这个条款建立在"Semgrep + CodeQL 召回足够"的前提上。实际上引擎对**业务逻辑漏洞 / 鉴权绕过 / 多步攻击链 / 项目特有反模式**召回很差 — 而这恰恰是 AI + AgentSkills 方法论文档擅长的地方。

如果坚持 ADR-0004 原条款，这些类别的 finding **永远不会被任何引擎产出**，AI 后处理无论多聪明都无能为力（后处理是精筛，不是召回兜底）。

## Decision

### 1. 三层架构 + 多引擎并行

```
                 拉源码 → 提取器 → 知识入库 → 写库
                                              ↓
                            ┌────── 扫描引擎层（多源并行）──────┐
                            │  Semgrep      — 模式漏洞          │
                            │  CodeQL       — taint flow         │
                            │  CVE 扫描     — 依赖漏洞           │
                            │  Secrets 扫描 — 硬编码密钥          │
                            │  IaC 扫描     — Dockerfile / k8s   │
                            │  AI + AgentSkills（限定类别）       │
                            │  master_rules.json                  │
                            └─────────────┬───────────────────────┘
                                          ↓
                            ┌────── AI 后处理层 ──────┐
                            │  跨源融合 / 去重           │
                            │  误报过滤                  │
                            │  严重度判定                │
                            │  AgentSkills（方法论上下文） │
                            │  修复建议                  │
                            │  build_ai_context()        │
                            └──────────────┬─────────────┘
                                           ↓
                            ┌────── 输出层 ────┐
                            │ findings 表       │
                            │ GitLab Issue API   │
                            │ 报告 / 通知        │
                            └────────────────────┘
```

**核心规则:**
- **扫描引擎层** 的所有引擎产 finding，**写到统一的 findings 表**（schema 见后续 ADR）
- **AI 后处理层** 是 finding 的唯一消费者 — 它不直接读源码，只读 findings + 业务上下文 + skill 方法论
- **输出层** 是后处理之后的成品（写 GitLab Issue / 报告 / 通知）

### 2. 修订 ADR-0004:AI 可以直接扫源码，但**受限**

**原条款**（ADR-0004 第 35-37 行）:

> "明确不做的事:不让 AI 充当扫描器本身（AI 不直接对源码做 SAST 检测）"

**修订条款（本 ADR 替换）:**

> AI 可作为扫描引擎之一直接扫源码，但**严格限于 SAST 弱项类别**:
> - 业务逻辑漏洞（违反领域不变量）
> - 鉴权绕过 / 多租户隔离漏洞
> - 多步攻击链（单个引擎追不到）
> - 项目特有反模式（依赖 CLAUDE.md 里的"已知误报"反向描述）
> - 加密 API 误用（语义层面）
>
> **通用模式漏洞（SQL injection / XSS / 硬编码密钥 / taint flow / 反序列化 等）仍由 Semgrep / CodeQL / 专用工具主导**，AI 不重复劳动。

理由:
- 通用模式漏洞 SAST 已经很准很快很便宜，AI 上去是浪费
- 业务逻辑 / 鉴权类漏洞 SAST 召回天生差（没有通用模式可匹配），不让 AI 扫这些就**永远漏报**
- AI 限定范围跑成本可控，不会失控

### 3. AgentSkills 双层接入

**位置一:扫描引擎层（用作扫描指南）**

AI 在做"限定类别"扫描时，按漏洞类别加载相关 AgentSkill 的 `Workflow` 段作为方法论指南。例如:
- 扫"鉴权绕过" → 加载 `auth_bypass_*` / `idor_*` 相关 skills
- 扫"业务逻辑" → 加载相关 OWASP / API Security skills

**位置二:AI 后处理层（用作判定方法论）**

后处理时按 finding 类型 + CWE id 检索相关 skills 拼到 prompt，让 AI 按 skill 的 `Workflow` / `Verification` 段判断 finding 是否真实、严重度多少、怎么修。

**不接入**:Threat Hunting / Malware Analysis / Memory Forensics / OT-ICS / Mobile 等运行时 / 应急响应类 skills（约 70-80% 的 754 个 skill）— 跟我们白盒 SAST 场景无关。**选择性加载**而非整库。

### 4. CVE 扫描的位置和工具

**位置**:扫描引擎层，跟 Semgrep / CodeQL 并列。

**工具选型不在本 ADR 范围**（属于实现选择，可换）。候选:
- **Trivy** — 覆盖 deps + Dockerfile + 容器 + secrets，全栈型
- **OSV-Scanner** — Google 维护，OSV 数据库，纯粹的依赖 CVE
- **Dependency-Check** — OWASP 老牌，Java 友好

输出**统一 finding 格式**，下游处理跟其他引擎一样。

### 5. 其他扩展引擎的接入约定

新接入扫描引擎必须满足:
1. **输入**:本地代码路径（拉好的服务源码根）
2. **输出**:JSON 格式 findings，能映射到统一 finding schema（包含 `engine` / `rule_id` / `severity` / `file_path` / `line_number` / `message` / `cwe?` / `cve?`）
3. **失败不阻塞**:一个引擎失败不能拖垮其他引擎或整个扫描
4. **超时**:每个引擎有独立超时（默认 5 分钟），超时即弃用其结果
5. **可降级**:可通过配置禁用，AI 后处理对引擎组合不做强假设

### 6. 集成优先级

**Phase 1 必须接（按顺序）**:
1. **Findings 统一 schema + 表** — 没这个其他都没地方放
2. **Semgrep**
3. **CodeQL**
4. **CVE 扫描**
5. **跨引擎 findings 去重 / 融合**

**Phase 1 应该接**:
6. **Secrets 扫描**（Trufflehog / Gitleaks）
7. **IaC 扫描**（Checkov / KICS）
8. **AI + AgentSkills（限定类别）** — 实现本 ADR 第 2 条
9. **CVE 富化**（NVD / OSV 查 CVSS / CWE）
10. **GitLab Issue 推送**

**Phase 2**:
- 容器镜像扫描
- EPSS 评分
- HITL 评审流
- License 合规
- DAST（已在 ADR-0002 标记 Phase 2）

## Consequences

### 好处

- 多引擎并行，互补盲区:模式漏洞靠 SAST，语义漏洞靠 AI
- 引擎可插拔，每个引擎走统一约定，加新引擎成本低
- AI 不再被禁止扫源码 — 但被限定在合理范围
- AgentSkills 既参与扫描又参与判定，价值最大化
- finding 数据收口在一张表，下游所有处理统一

### 代价

- 引擎数量越多，融合层逻辑越复杂（去重、冲突解决）
- AI 扫源码限定类别但仍比纯后处理贵（多了一轮 token）
- 引擎间结果不一致时，需要明确的 confidence 计算规则
- 跨引擎超时 + 重试 + 失败隔离需要工程纪律

### 不做的事

- **不**做 AI 全代码扫描（成本不可控 + 召回不保证）
- **不**做向量 RAG 加载 skills（数量虽多但每次只选少数相关，结构化检索就够）
- **不**用 AgentSkills 的 skills 里的 `scripts/` 做执行（Phase 1 只用文档部分）
- **不**用商业 SAST（Snyk Code / SonarQube / Checkmarx / Fortify）— 优先开源工具链
- **不**接 Threat Hunting / Malware / DFIR 类 skill（运行时场景，跟白盒无关）

## Related

- [ADR-0002 Phase 1 范围限定 SAST](0002-phase-1-scope-sast-only.md)
- [ADR-0003 master_rules.json 作为规则源](0003-master-rules-as-rule-source.md)
- [ADR-0004 扫描架构基线（本 ADR 修订其第 2 条）](0004-scan-architecture-semgrep-codeql-plus-ai.md)
- [ADR-0005 按 API 接口扫描](0005-scan-by-api-interface.md)
- [ADR-0010 数据库与 Schema](0010-database-and-schema.md)
- [ADR-0011 业务知识入库 CLAUDE.md](0011-business-knowledge-via-claude-md.md)
