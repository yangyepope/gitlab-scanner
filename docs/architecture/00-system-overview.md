# GitLab Security Scanner — 全景图

> 2026-06-18 · 截至当前 commit
>
> 把"系统由哪些东西组成"和"一次扫描怎么跑"压在同一张 Mermaid 图里。
> 8 个阶段从左到右,组件按阶段聚类。下半部分是文字解读。

```mermaid
%%{init: {'flowchart': {'nodeSpacing': 35, 'rankSpacing': 50}}}%%
flowchart LR

    %% ── EXTERNAL ────────────────────────────────────────────────
    subgraph EXT["🌐 外部系统"]
        direction TB
        GL[GitLab<br/>Webhook + API]
        GW[Anthropic 网关<br/>asf.paraview.cn:8080]
        NVD[NVD CVE<br/>NIST API]
        UP[mukul975/Anthropic-<br/>Cybersecurity-Skills]
    end

    %% ── STEP 1: TRIGGER ─────────────────────────────────────────
    subgraph S1["①触发"]
        direction TB
        WH["/webhook<br/>FastAPI"]
        PARSE[parser.py<br/>→ ChangeEvent]
    end

    %% ── STEP 2: ROUTING ─────────────────────────────────────────
    subgraph S2["②路由+调度"]
        direction TB
        MAP[mapper.py<br/>ChangeEvent +<br/>manifest.yml<br/>→ ServiceChange]
        COORD["ScanCoordinator<br/>dedup +<br/>supersession +<br/>concurrency"]
    end

    %% ── STEP 3: SOURCE ──────────────────────────────────────────
    subgraph S3["③拉源码+建索引"]
        direction TB
        FETCH["source_sync<br/>LocalDir / GitLab"]
        EXTRACT["interface +<br/>feign extractors<br/>(写 DB)"]
    end

    %% ── STEP 4: PRE-SCAN ────────────────────────────────────────
    subgraph S4["④扫描前分析"]
        direction TB
        L1[Layer 1<br/>dependency_<br/>analyzer]
        L2[Layer 2<br/>artifact_<br/>discovery]
        L3[Layer 3<br/>group_<br/>scheduler]
        KB["KnowledgeIngestor<br/>(分类器走 Claude CLI)<br/>→ ServiceKnowledgeDocRow"]
    end

    %% ── STEP 5: PARALLEL ENGINES ────────────────────────────────
    subgraph S5["⑤7 引擎并行扫描"]
        direction TB
        E1[Semgrep<br/>p/default]
        E2[Trivy<br/>vuln+misconfig+secret]
        E3[Trufflehog<br/>800+ detector]
        E4["Dependency-<br/>Check<br/>--noupdate"]
        E5["CodeQL<br/>build DB +<br/>java-code-scanning"]
        E6["SpotBugs +<br/>Find-Sec-Bugs"]
        E7["AIEngine<br/>(Sonnet, 可选 Opus)"]
    end

    %% ── STEP 6: AI DEEP DIVE ────────────────────────────────────
    subgraph S6["⑥AI 逐接口审计"]
        direction TB
        PLAN["plans =<br/>interfaces ×<br/>categories"]
        METH["per-category<br/>methodology<br/>(skill loader)"]
        SCOPE["call-graph<br/>scope<br/>(CodeQL ql)"]
        RULES["rules block<br/>(master_rules +<br/>ASVS)"]
        LLM["Claude CLI<br/>subprocess<br/>concurrency=8"]
        PARSE2["tolerant JSON<br/>parser<br/>(fence-aware)"]
    end

    %% ── STEP 7: POST-PROCESS ────────────────────────────────────
    subgraph S7["⑦后处理"]
        direction TB
        ATTR[finding ↔<br/>interface attrib]
        CORR["corroborate<br/>(file + line±5 +<br/>CWE → group)"]
    end

    %% ── STEP 8: OUTPUT ──────────────────────────────────────────
    subgraph S8["⑧落库+导出"]
        direction TB
        PG[(PostgreSQL<br/>findings +<br/>finding_groups +<br/>interfaces)]
        REPORT["JSON dump<br/>/var/cache/<br/>scanner/reports/"]
    end

    %% ── STORAGE ─────────────────────────────────────────────────
    subgraph STG["💾 共享卷"]
        direction TB
        SRC[/var/cache/scanner/<br/>local/{svc}/]
        MVN[maven-cache<br/>~/.m2 共享]
        DC[dc-data<br/>NVD DB]
        CQL[codeql-db/<br/>{lang}-{hash}]
        SKILL[data/skills/<br/>159 vendored]
    end

    %% ── SIDECAR ─────────────────────────────────────────────────
    subgraph SC["⚙️ sidecar"]
        SYNC[nvd-sync<br/>24h loop<br/>--updateonly]
    end

    %% ── FLOWS ───────────────────────────────────────────────────
    GL -->|push/MR| WH
    WH --> PARSE --> MAP --> COORD --> FETCH
    GL -.->|clone/archive| FETCH
    FETCH --> SRC
    FETCH --> EXTRACT
    EXTRACT --> S4
    L1 -->|missing SNAPSHOT| L2
    L2 -.->|find producer| GL
    L3 -.->|future entry| COORD
    KB -.->|分类| GW

    S4 --> S5
    E5 --> CQL
    CQL --> SCOPE
    E4 --> DC
    SYNC -.->|每日刷新| DC
    SYNC -.-> NVD
    E6 --> MVN

    E7 --> S6
    PLAN --> METH & SCOPE & RULES
    METH -.->|score| SKILL
    UP -.->|vendor 脚本| SKILL
    METH & SCOPE & RULES --> LLM
    LLM -.-> GW
    LLM --> PARSE2 --> S7

    E1 & E2 & E3 & E4 & E5 & E6 --> ATTR
    PARSE2 --> ATTR
    ATTR --> CORR --> PG
    CORR --> REPORT

    %% styling
    classDef external fill:#fff7e6,stroke:#fa8c16,stroke-width:2px
    classDef phase fill:#e6f7ff,stroke:#1890ff,stroke-width:2px
    classDef storage fill:#f6ffed,stroke:#52c41a,stroke-width:1px
    class EXT,GL,GW,NVD,UP external
    class S1,S2,S3,S4,S5,S6,S7,S8 phase
    class STG,SRC,MVN,DC,CQL,SKILL,SC,SYNC storage
```

---

## 这是干什么的

一个 **GitLab 接入的 Java 安全扫描平台**,目标是把企业内部多 repo monorepo 的代码合入 / MR 实时扫一遍,把发现喂给现有的"流量采集 + Agent Space"做下一步分析。**纯记录,不阻断 CI**。

核心想法:**多引擎并行 + AI 深度审计 + 跨引擎佐证**。不只是把 Semgrep / Trivy / CodeQL 的输出拼一起,而是用 Claude (`ai_sonnet`) 在每个 API 接口上跑 12 (+10 LLM) 个 OWASP 维度的审计,然后用 file + line±5 + CWE 三元组把多引擎结果按 finding group 聚合。

---

## 用了哪些东西

**SAST 引擎**: Semgrep (p/default)、Trivy (vuln+misconfig+secret)、Trufflehog (深度密钥)、OWASP Dependency-Check (NVD CVE)、CodeQL (`java-code-scanning.qls` + 自定义 `call-graph.ql`)、SpotBugs+Find-Sec-Bugs (字节码 SAST,需先 `mvn install`)。

**AI 栈**:
- Claude Sonnet 4.6 / Opus 4.8 via `claude` CLI subprocess (绕公司网关 User-Agent 限制)
- `DiskSkillLoader` 加载 159 个 vendored skill (来自 mukul975 cybersecurity-skills,Apache 2.0),按 MITRE/NIST/D3FEND/subdomain/keyword 五维加权选 skill 进 prompt
- per-category methodology cache + Anthropic prompt cache (ephemeral_1h)
- 跨接口 KnowledgeIngestor 提前把业务 .md 灌进 system prompt

**基建**: FastAPI + pydantic-settings v2、SQLAlchemy 2.0 async + asyncpg、PostgreSQL 16、Docker Compose (含 NVD sync sidecar)。

**跨 repo**: 三层方案 — `dependency_analyzer` 预警缺失 SNAPSHOT → `artifact_discovery` GitLab Search/Enumeration 找生产者 → `group_scheduler` 拓扑排序整组先扫生产者。

---

## 优点

| 维度 | 优势 |
|---|---|
| **覆盖** | 7 引擎 + AI,覆盖 SAST + SCA + secrets + 字节码 + LLM Top 10 (自动启用) |
| **精度** | AI 每个接口 × 类别一条 prompt,业务上下文 + 接口源码 + 调用链 scope 都进 |
| **可佐证** | finding_groups 表把 ≥2 引擎对同位置发的同 CWE 聚合,后处理可加 confidence |
| **可演化** | Skill 库走 vendoring + manifest,upstream 更新 = `git pull` + 跑 `vendor_skills.py`,不改代码 |
| **跨 repo 不再 silent** | Layer 1 提前 warning,Layer 2 自动找上游 repo,Layer 3 整组拓扑 |
| **运维分离** | NVD 同步独立 sidecar,scan 永远 `--noupdate`,NIST API 抖动不会阻塞 |

---

## 缺点 / 当前已知的硬骨头

| 问题 | 严重度 | 状态 |
|---|---|---|
| AI scan 慢 (4h+ on aam-parent),即使 concurrency=8 也吃 ~30 分钟 | 中 | concurrency 已修 #173,timeout 已修 #172,fence parser 已修 #171,call-graph qlpack 已修 #170。下次跑期望 ~30 min |
| Claude CLI subprocess 启动 ~150ms 开销 × 468 plan = ~70s 纯启动浪费 | 低 | 等服务账号 token 后切回 HTTP |
| 没 admin REST endpoint 触发 `scan_group()`,Layer 3 只能从 Python 调 | 中 | 暂未做 |
| 没把 finding 推回流量采集平台 / Agent Space | 中 | 出口侧 (Step 8) 只有 JSON dump,集成接口未做 |
| `master_rules.json` 2038 条规则 0 条 LLM 相关 — 静态规则没覆盖 LLM | 低 | 已在 #165 描述里标 follow-up |
| 跨语言 call-graph 只有 Java,Python/JS/Go 都 fallback 到 whole-file scope | 中 | 架构留了 LanguageAwareCallGraphProvider 注册点 |
| GitLab Search API 需要 EE/Elasticsearch — 免费版只能走 enumeration (O(N) projects) | 中 | 已有 fallback |
| `dependency_analyzer` 不解 `${property}` 不继承 `<parent>` dependencyManagement,会漏 prop-versioned SNAPSHOT | 低 | 已在 module docstring 标限制 |

---

## 难点

1. **AI false positive vs business context** — 默认 Claude 不知道这是单管理员场景 (`SECURITY.md` 写明),会一律按多 user/多 tenant 模型报 BOLA/BFLA。靠 KnowledgeIngestor + SECURITY.md 抑制,但 prompt 越大,慢,而且抑制有限。
2. **跨 repo SNAPSHOT 链路** — `tap-client:1.0.0-SNAPSHOT` 在另一 repo,scan 时无 jar → maven 编译挂 → CodeQL 半成品 → AI scope 残缺 → finding 质量下降。三层都为这个问题。
3. **Claude 网关限流** — 公司网关 GW-2006 在高并发下 429,所以 v1 设了 concurrency=1。SkillLoader 让 prompt 命中 cache 后能拉高,但不能无限。
4. **CodeQL DB 持久化 vs `.qlx` 权限** — Docker COPY 的 qlpacks 模式 600 导致每次扫都重 compile 30 分钟,要在 Dockerfile chmod a+rX。已修但是个坑。
5. **多 engine corroboration 误聚合** — `file + line±5` 在大 controller 容易把不同 finding 误并,目前还没 confidence 加权,只是分组。
6. **Skill 选择有 cap 触发** — 5/125 skills kept (60K 字符上限) 时已经丢了 96% 候选,要么提高 cap (prompt 太大) 要么提高 selection 精度 (现在多维加权但还粗)。

---

## 后续优化

**短期 (1-2 周)**:
- Docker rebuild + 跑一次完整 scan,验证 concurrency=8 + fence parser + qlpack 三个修复的联合效果,期望 30 分钟跑完 + AI findings 数恢复到 v2 的 144+
- Admin REST endpoint 暴露 `scan_group(name)` 给 Layer 3 用
- Finding → 流量采集平台 push (出口集成,task 还没拆)

**中期 (1-2 月)**:
- 给非 Java 写 call-graph.ql (Python/JS/Go),把 LanguageAwareCallGraphProvider 真填满
- `master_rules.json` 补 LLM 静态规则 (Semgrep YAML → master rules)
- finding_groups 加 confidence 加权 (引擎数、严重度一致性、AI 复述质量)
- KnowledgeIngestor 走增量 (现在每次 scan 全跑)

**长期**:
- 把 Anthropic CLI 换成 batch API (Sonnet 50% off) — 468 plan 都不是实时的
- 跑全公司 monorepo 群,Layer 3 拓扑跑通后,maven-cache 复用率应该能再上一档
- AI 出 fix patch 推 MR,而不只是 finding 描述
- 内置 `triage queue` (现在用 JSON dump,人工 review)

---

## 我能想到的其他点 (用户没提)

1. **可复现性** — 同一 commit 不同时间扫,AI findings 可能漂移 (Claude 不稳定 + skill catalog 升级 + master_rules 升级)。可以在 ScanResult 里固化 `(model_id, prompt_version, skill_manifest_sha, rules_sha)`,后处理基于这个去重。
2. **多租户**: 当前 scanner 假设单一团队,不区分谁 own 哪个 service。如果别的小组也想用,需要 `tenant_id` 贯穿 finding/group/knowledge_doc。
3. **回扫历史** — 现在只跑增量 push/MR。规则升级后老代码不会自动回扫。可加 `replay(service, since_sha=)` 入口。
4. **AI cost 可观测性** — 没有 per-scan token / 美元统计。Claude CLI subprocess 不返回 token usage,要切回 HTTP 才好量。
5. **测试数据** — backend/scripts/fixtures/vuln_project 是一个最小 fixture,但没有 LLM-Top-10 触发用的 fixture (没人测过 OWASP_LLM_*)。
6. **冷启动慢** — 第一次扫 java repo 触发 CodeQL build (~30 min) + NVD sync (~10 min with key)。新部署体感差,需要 warmup 流程或者预 seed dc-data 卷。
7. **审计 trail** — finding 的 `rule_id` 记录了 AI 选哪条规则,但没记 prompt 内容 / skill 选了哪些。出现质量回归时复现困难,可以加 `prompt_digest_sha` 字段。
8. **依赖 Claude CLI** — 单点风险,如果 Anthropic CLI 卡死(已经见过 120s 超时),整批 plan 串行被拖。需要 per-call kill + 重试更激进。
