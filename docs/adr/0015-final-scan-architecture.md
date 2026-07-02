# 通用型扫描架构最终设计

## Status

Accepted (2026-06-15)

**本 ADR 修订以下既有 ADR 的具体条款（其余内容仍然有效）:**

- [ADR-0004](0004-scan-architecture-semgrep-codeql-plus-ai.md) — "AI 不直接扫源码" 条款已被 ADR-0014 修订；本 ADR 进一步把 AI 扫描从 per-file 模型升级到 **per-interface scope**
- [ADR-0005](0005-scan-by-api-interface.md) — "按 API 接口扫描" 的落地实现锁定为 **AI per-interface + 工具 per-file 双轴并行**
- [ADR-0006](0006-cross-service-tracking-via-manifest.md) — "跨服务追踪" 在 AI 扫描时也消费此信息（per-interface scope 含跨服务调用链）
- [ADR-0012](0012-multi-engine-scan-architecture.md) §6 优先级 — CodeQL 因为出图谱是 AI per-interface 的必需输入，**从优先级 #7 回升到 P0**
- [ADR-0014](0014-ai-as-primary-scan-engine.md) §3.1 — 我此前编的 5 个 hunt category 缺乏依据，**废弃**;新的 category 集合 derive from `master_rules.json` + OWASP API Top 10

## Context

经过本次 session 的实测 + 反复讨论，几个关键事实:

1. **Semgrep 单引擎实测在 9 服务上只找 14 个 finding**（`p/default` 规则集；之前 `p/security-audit` 只 4 个）— 远低于真实存在的漏洞数
2. **模式引擎天花板约 3 位数 finding**；CodeQL 接进来再翻倍也仍然不够 — 业务逻辑 / 鉴权 / 多步链 / 项目特有反模式类**根本无模式可匹配**
3. **AI 主引擎是唯一能解决业务逻辑召回的方案**
4. **工具必须是通用型**:不仅 Java，也要支持 Python / JS-TS / Go / C# / Ruby 等任意语言（ADR-0001 已定）
5. ADR-0005 设计了"按接口扫描"，但当时只 file-based 实现 — **真正"按接口"需要 CodeQL 调用图**
6. ADR-0006 设计了"跨服务追踪" — **AI 扫描时也要消费这个信息**(per-interface scope 应含跨服务可达代码)
7. `master_rules.json` 2,038 条规则是 **Semgrep + CodeQL 合并产物的元数据索引**，不是可执行规则;**作为 AI 知识库使用**，不替代任何工具

本 ADR 把这些散落决定**统一锁定**。

## Decision

### 1. 双轴扫描架构

```
                  代码（多语言）
                       │
   ┌───────────────────┴───────────────────────┐
   ↓                                           ↓
文件轴 (工具引擎)                  接口轴 (AI 引擎)
  Semgrep × 多 rule packs           per-interface scope:
  CodeQL × security suite               handler + 调用图可达代码 bundle
  CodeQL × 自定义 query 出调用图           ↓
  Trufflehog × secrets                AI × Sonnet × N categories
  Trivy × CVE + IaC + image           AI × Opus × N categories
  SpotBugs × Java                         ↓
       ↓                                  ↓
       └─────────── findings 表（per-engine 行）───────────┘
                       │
                       ↓
            AI 后处理 / 跨引擎佐证 / verdict
                       │
                       ↓
              人工 review 队列 + GitLab Issue
```

**两轴并行，互不阻塞，failure-isolated**。同一漏洞两轴都报 → confidence HIGH;只一轴报 → LOW（不删，标记后留人审）。

### 2. 通用型 = Language Detector + ExtractorRegistry + 优雅降级

**Language Detector**: 自动判断 service 包含哪些语言。
- 主算法:**GitHub Linguist** 库（业界标准，准确）
- 兜底:`manifest.service.language` 显式声明（如有，信 manifest）
- 输出:`{ "java": 8500 LOC, "python": 200 LOC, ... }` — **混合语言 service 的所有语言都参与**

**ExtractorRegistry**:

```python
EXTRACTORS: dict[str, Extractor] = {
    "java/spring":       SpringExtractor(),
    "java/feign":        FeignExtractor(),
    "python/fastapi":    FastApiExtractor(),
    "python/flask":      FlaskExtractor(),
    "js-ts/express":     ExpressExtractor(),
    "js-ts/nestjs":      NestJsExtractor(),
    "go/gin":            GinExtractor(),
    # 未来:加一行即可
}
```

**派发逻辑**:detected languages → registry 里命中的全跑，每个 extractor 实现统一 `Extractor` Protocol，输出统一 `ExtractedInterface`。

**优雅降级**:Registry 里没有 entry 的语言 → 工具引擎（Semgrep / Trivy / Trufflehog）**照跑**，跳过接口画像 + per-interface AI。不崩、有 warning log。

### 3. Phase 1 必建的 Extractor (7 个)

| 优先级 | (语言, 框架) | 状态 |
|---|---|---|
| P0 | Java / Spring MVC | ✅ 已建（SpringExtractor） |
| P0 | Java / Spring Cloud OpenFeign | ✅ 已建（FeignExtractor） |
| P0 | Python / FastAPI | 待建 |
| P0 | Python / Flask | 待建 |
| P0 | JS-TS / Express | 待建 |
| P0 | JS-TS / NestJS | 待建 |
| P0 | Go / Gin | 待建 |

**Phase 2 按需补**:JAX-RS / Quarkus / Django REST / Koa / Fastify / Echo / net/http / gRPC / ASP.NET Core / Rails 等。

### 4. AI 主引擎:per-interface scope（不是 per-file）

**Scope 组装流程:**

```
对每个 interface I:
  1. 从 CodeQL 调用图查:I.handler 可达的所有方法
  2. 跨服务边界:如果链尾是 Feign / RPC 调用，用 Feign 提取器 + 接口表 join 找对端
  3. Bundle 这些方法的源码 (包含 file:line 标注)
  4. 喂 AI prompt:
     - 业务上下文:CLAUDE.md（ADR-0011）
     - 漏洞知识:master_rules.json 相关 CWE 的 description
     - 接口画像:I 的 path / method / handler FQN
     - 代码:第 3 步的 bundle
     - 类目限定:当前 hunt category 的指导
```

**Findings 天然挂 `interface_id` = I.id**，**不再需要 L2 包含归属启发式**。

### 5. CodeQL 角色双重

CodeQL 在本架构里同时扮演两个角色:

| 角色 | 用法 |
|---|---|
| **A. 标准引擎** | 跑 `codeql analyze --format=sarif` 用 security pack → 产 findings 直接入库 |
| **B. 图谱提取器** | 跑**自定义 query** 出调用图 JSON → 喂给 AI 当 scope 输入 |

两套 query 各跑各的，互不依赖。**单服务调用图由 CodeQL 出**；跨服务部分由我们 join。

### 6. 跨服务调用链 join

CodeQL **不**直接跨服务（一个 DB 一个 codebase）。跨服务桥接方式:

```
service A 的 method 调 FeignClient.someMethod()
   ↓
service_feign_interfaces 表查 target_service + interface_fqn
   ↓
service_interfaces 表按 (target_service, http_method, path) 反向匹配
   ↓
找到对端 service B 的对应 handler interface
   ↓
对端的 scope 也加入当前 AI 扫描的 bundle
```

这套逻辑 **复用现有 Feign 提取器（已建）+ 接口表（已建）**，新增的是 join 模块。

### 7. AI 双 pass (Sonnet + Opus)

每个 (interface × category) 跑两次:
- **Sonnet pass** — 主要扫描，cost 友好
- **Opus pass** — 深度独立判断（不参考 Sonnet 输出）

**两个 finding 都写库**（findings 表 per-engine 行;engine 标 `ai_sonnet` 或 `ai_opus`）。

跨 pass 互相不知道对方结论，**后续 verdict 层综合判断**。如果两 pass 都报同一 finding → confidence HIGH;只一个报 → LOW。

### 8. 多引擎全开（扫描引擎层）

每 service 跑（按 language 自动派发）:

| 引擎 | 何时跑 | 输出 |
|---|---|---|
| Semgrep × 多 rule packs (`p/default + p/java + p/owasp-top-ten + ...`) | 任何语言 | findings (file:line) |
| CodeQL × security suite | 支持的语言 (Java/JS/TS/Py/Go/C#/Ruby) | findings + 调用图 JSON |
| CodeQL × 自定义 query | 同上 | 调用图 JSON |
| AI × Sonnet × N categories | 有 extractor 的语言 | per-interface findings |
| AI × Opus × N categories | 同上 | per-interface findings |
| Trufflehog | 任何语言 | secrets findings |
| Trivy | 任何语言 | CVE + IaC + 容器 findings |
| SpotBugs / Find-Sec-Bugs | Java only | Java 字节码层 findings |

**failure-isolated（ADR-0012 §5）**:任一引擎失败不阻塞其他。

### 9. AI category 集合 derived from `master_rules.json` + OWASP API Top 10

**废弃 ADR-0014 §3.1 我编的 5 个 category**（authz_bypass / business_logic / multi_step_attack / crypto_misuse / known_fp_drift）— 缺乏依据。

**新 category 来源:**

**A. master_rules.json 按 CWE 大类分组** — 自动从 2,038 条规则的 `primary_cwe` 字段聚类（取规则数 > N 的 CWE 作为 category）

**B. OWASP API Security Top 10 (2023)** — 10 个权威分类作为补充:
- API1 BOLA / API2 Broken Authentication / API3 BOPLA / API4 Unrestricted Resource Consumption / API5 BFLA / API6 Sensitive Business Flows / API7 SSRF / API8 Security Misconfiguration / API9 Improper Inventory / API10 Unsafe Consumption of APIs

**C. 项目特有 — `known_fp_drift` 保留**(检查 CLAUDE.md "已知误报"章节是否随代码失效)

**每个 category 的 prompt:**
- 系统部分由人类工程师写（提示 AI 该找啥、不该找啥）
- 用户部分**自动**塞进 master_rules.json 里对应 CWE 的 description（来自工具元数据，不是我编的）

每个 category 都能追溯到:`master_rules.json` 的条目 / OWASP 编号 / CLAUDE.md 章节。**全部有依据**。

### 10. `master_rules.json` 角色 = AI 知识库

不是工具。不是规则执行器。

**用法**:
- AI 扫一段代码时，按当前 category 自动抽取相关 CWE 的 description / OWASP 标签 / CWE 名拼进 prompt
- AI 据此判断"这段代码可能违反什么漏洞类"
- master_rules.json 的内容**不需要人工再整理** — 直接读

**不用法**:
- 不让 AI 用 description 文字去匹配代码模式（这是 Semgrep / CodeQL 的活，工具自己做更准）
- 不替代 Semgrep / CodeQL 跑

### 11. 业务规则来源 = CLAUDE.md (ADR-0011)

**不需要单独整理"AI 规则文件"**。CLAUDE.md 5 节（服务概览 / 业务概念 / 数据模型 / 安全设计 / 已知误报）就是 AI 需要的全部"项目知识"。

通用漏洞规则 → master_rules.json
项目业务规则 → CLAUDE.md
**两者并列输入 AI，不重叠**。

### 12. N:M finding-interface 关联

**Phase 1 就建 `finding_interface_links` 联表**（不再延后到 Phase 2）。

**原因**:per-interface AI 扫描必然产生"同一 finding 影响多个 interface"的情况（如:`StringUtil.escape()` 有漏洞，10 个 interface 调它 → AI 在 10 次扫描里都看到它）。1:1 `findings.interface_id` 列保留向后兼容（"first seen on" 的那个 interface），N:M 表记录所有受影响 interface。

**Schema**:

```sql
CREATE TABLE finding_interface_links (
  id BIGSERIAL PRIMARY KEY,
  finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  interface_id BIGINT NOT NULL REFERENCES service_interfaces(id) ON DELETE CASCADE,
  via TEXT,  -- "direct_handler" | "transitive_call" | "cross_service_feign"
  created_at TIMESTAMP NOT NULL DEFAULT NOW(),
  UNIQUE (finding_id, interface_id)
);
```

### 13. 跨引擎佐证 + confidence

| 状况 | confidence | 处理 |
|---|---|---|
| ≥ 2 个引擎报同 finding（dedup_key 一致） | HIGH | 优先处理 |
| 单引擎报 | LOW | 不删，进人工 review 队列 |
| AI 双 pass 都报 | MEDIUM 加分 | 跨 model 佐证 |
| AI 报 + 工具报 | HIGH | 跨类型引擎佐证最有价值 |
| AI 报但 CLAUDE.md "已知误报"章节明确排除 | 标 `auto_suppressed` | closed_reason = "suppressed", closed_by = "auto:claude_md" |

**任何 finding 都不自动删** — 全部留在表里，状态 / verdict 区分。

### 14. CodeQL DB 按 (service, sha) 缓存

CodeQL 数据库建一次 5-10 分钟（一个服务）。每个 webhook 重建 = 不可接受。

**缓存策略**:
- `<cache>/codeql-db/<service_name>/<sha>/` 存数据库
- 同 (service, sha) 命中 → 直接复用
- LRU 淘汰，预算 50GB
- 跟 `SourceProvider` 一样的缓存模式

### 15. AI 失败隔离

跟 ADR-0012 §5 / ADR-0014 一致:**单 (interface, category, pass) 失败不阻塞其他**。

具体:
- LLM timeout / HTTP error / 非法 JSON → 该轮 findings = []，标记 `engine_error`
- 其他 (interface × category × pass) 继续跑
- 整 engine 的 status 仍是 `ok`（不因为一个 interface 失败把整个 engine 标 failed）

## Consequences

### 好处

- **真正的通用型** — 任何语言只要写 extractor 就接入，架构无需改
- **per-interface AI 扫描** — ADR-0005 的"接口为基准"真正落地
- **跨服务可见** — AI 看到完整跨服务调用链，识别多步攻击 / NHI 信任边界
- **每个决定都有依据** — master_rules.json / OWASP / CLAUDE.md / ADR，**不再有"我编的"**
- **多引擎多 pass 互相佐证** — 召回上限和准确率一起提升
- **失败隔离严格** — 任何单点失败不影响整体

### 代价

- **CodeQL 接入工作量大** — DB 构建 + 自定义 query + 多语言版本
- **AI 双 pass cost 增加** — Phase 1 单服务约 $20-50，9 服务全量 $200-500
- **接口 extractor 待建 5 个**（FastAPI / Flask / Express / NestJS / Gin）— 每个 1-2 周
- **N:M finding-interface 增加 schema 复杂度**
- **CodeQL DB 缓存占盘** — 50GB 预算
- **per-interface 调度** — 504 接口 × 5 category × 2 model = ~5K LLM 调用 / 全量

### 不做的事（Phase 1 明确）

- **不**接 Snyk Code / Checkmarx / Fortify 等商业 SAST
- **不**用向量 RAG 做 skill / 规则 / 调用图检索（结构化够用）
- **不**做"AI 自己探索代码"（CodeQL 把图谱给齐了，AI 不需要 agentic loop）
- **不**自动关闭低 confidence finding（全部进人工 review）
- **不**做云端 vs 本地 LLM 混合调度（部署时选一个;`OpenAICompatibleAIClient` 已就绪）

## Related

- [ADR-0001 多 repo / monorepo 支持](0001-support-both-multirepo-and-monorepo-layouts.md)
- [ADR-0003 master_rules 作为规则源](0003-master-rules-as-rule-source.md) — 本 ADR 明确其"知识库"而非"规则执行器"角色
- [ADR-0004 扫描架构基线](0004-scan-architecture-semgrep-codeql-plus-ai.md) — 本 ADR 进一步修订
- [ADR-0005 按 API 接口扫描](0005-scan-by-api-interface.md) — 本 ADR 落地实现
- [ADR-0006 跨服务追踪](0006-cross-service-tracking-via-manifest.md) — 本 ADR 把 AI 扫描也纳入消费方
- [ADR-0010 数据库与 Schema](0010-database-and-schema.md)
- [ADR-0011 业务知识入库 CLAUDE.md](0011-business-knowledge-via-claude-md.md)
- [ADR-0012 多引擎扫描架构](0012-multi-engine-scan-architecture.md) — 本 ADR 修订其 §6 优先级
- [ADR-0013 Findings Schema](0013-findings-schema.md) — 本 ADR 增加 N:M finding-interface 联表
- [ADR-0014 AI 主引擎策略](0014-ai-as-primary-scan-engine.md) — 本 ADR 修订其 §3.1 (废弃我编的 5 category)
