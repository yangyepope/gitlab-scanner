# Roadmap — 组件化 / 提示词优化 / 新引擎扩展

> 2026-06-19 · 起点 = 当前 main 分支(含 SkillLoader + Layer 1/2/3 + OWASP LLM Top 10 + #170–#173 quick wins)。
>
> 不是 ADR,不是 PRD;是接下来要拆 issue 的工作清单。每项注明 **当前痛点 → 目标态 → 拆解到 PR 粒度的子任务 → 验收信号 → 顺序约束**。

---

## A. 组件化:把流程从代码搬到配置

### A.1 当前痛点

- `scan.py::RealScanner._build_default_engines()` 把 7 个引擎按数组顺序 hardcode,新部署想关掉某个引擎要改代码。
- pre-scan 阶段(`dependency_analyzer` / `artifact_discovery` / `KnowledgeIngestor` / `detect_llm_usage`)不走 `ScanEngine` Protocol,各自有自己的入参/出参签名 — 加新一步要改 `scan.py::__call__` 主流程。
- `GroupScheduler` (Layer 3) 没有 admin endpoint 触发,只能从 Python 调。
- 没有「跳过某 service 的某些引擎」的能力(例如 docs-only repo 不需要 SpotBugs)。

### A.2 目标态

```
┌─ pipeline.yml ───────────────────────────────┐
│ stages:                                       │
│   - id: fetch-source                          │
│   - id: extract-interfaces                    │
│   - id: dep-analyze                           │
│   - id: knowledge-ingest                      │
│     when: code_root.has(".md")                │
│   - id: engines                               │
│     parallel:                                 │
│       - semgrep                               │
│       - trivy: { ignore_unfixed: true }       │
│       - ai_sonnet:                            │
│           categories: owasp_api + owasp_llm   │
│   - id: corroborate                           │
│   - id: dump-json                             │
└──────────────────────────────────────────────┘
```

每个 `stage` 是一个独立模块,符合统一的 `Stage` Protocol:
```python
class Stage(Protocol):
    name: str
    async def run(self, ctx: ScanContext) -> StageResult: ...
    def is_available(self, ctx: ScanContext) -> bool: ...
```

`ScanContext` 是阶段间传递的可变对象(`code_root`, `service`, `findings_so_far`, `metadata`)。

### A.3 拆解(按 PR 大小)

| # | 任务 | 大小 | 依赖 |
|---|---|---|---|
| A1 | 抽 `Stage` Protocol + `ScanContext` dataclass + `Pipeline` runner(顺序/并行 driver)— 不改任何行为,纯重构 **✅ 已完成(FEAT-006,2026-07-02)** | M | — |
| A2 | 把现有 7 个引擎包成 Stage(thin adapter,delegating to `ScanEngine.scan`)| M | A1 |
| A3 | 把 pre-scan 4 步(dep / artifact / knowledge / llm-detect)也包成 Stage | S | A1 |
| A4 | `pipeline.yml` loader + `when:` 条件表达式(简单 expr,不要 jinja)| M | A1 |
| A5 | per-service 覆盖:`manifest.yml.services[].pipeline_overrides` 让某 repo 关 SpotBugs | S | A4 |
| A6 | Entry points 发现:`backend/pyproject.toml` 加 `[project.entry-points."scanner.stages"]`,外部包可注册 stage | M | A1, A2, A3 |
| A7 | Admin REST `POST /api/admin/scan-group` 触发 `GroupScheduler.scan_group` | S | — (可并行) |
| A8 | Stage 之间 ScanContext 序列化(JSON)→ 中断恢复 / 远程跨进程 stage 拼装 | L | A1, 半年内可选 |

### A.4 验收

- 单测:同一份 manifest + pipeline.yml,跑出来的 finding 数跟当前 hardcode 路径完全一致(回归保护)。
- 集成:写一个 `pipeline-minimal.yml` 只跑 Semgrep + Trivy,确认 AI engine 不被实例化(不烧 token)。
- 配置错误友好:未知 stage_id 启动期报错,不能等到 scan 时才抛。

### A.5 顺序约束

A1 是基石,先做。A2 / A3 / A4 可以并行小步走。A5 是 nice-to-have。A6 / A7 / A8 都是 A1-A4 完成后的扩展。

---

## B. 提示词系统:从字符串拼接到可观测的版本系统

### B.1 当前痛点

- `categories.py` 每个 category 的 `system_prompt` 是手写大字符串,改一行没有 diff 友好的边界。
- `prompt_version="v1"` 字段存在但没人用 — 跨版本 AB 没数据。
- DiskSkillLoader 60K char cap 砍了 96% 候选 skill(`5/125 skills kept` 这种 log 比比皆是),但 60K 是凭感觉拍的。
- 没记录任何一次实际发出去的 prompt 内容 — finding 漂移时复现困难。
- 没有 eval 集 — 改 prompt 不知道是变好了还是变差了。
- 已知误报(`SECURITY.md` 里写的「单 admin」抑制规则)靠 ingestor 灌进 user prompt,但格式松散,LLM 经常忽略。

### B.2 目标态

把 prompt 切成 **5 个独立 slot**,每个都可单独版本化 + 可观测:

```
┌── system_prompt ──────────────────────┐
│ ROLE       (category-specific, vN)    │
│ ANCHORS    (CWE + MITRE + NIST)       │
│ METHODOLOGY(skill loader, vM, ≤30K)   │
│ NEGATIVE   (known FP from past scans) │
│ OUTPUT     (JSON schema, frozen)      │
└───────────────────────────────────────┘

┌── user_prompt ────────────────────────┐
│ SERVICE_CTX (knowledge docs, deploy)  │
│ RULES      (master_rules + ASVS, vR)  │
│ SCOPE      (call-graph + source)      │
└───────────────────────────────────────┘
```

每个 slot 独立 prompt_version。Finding 落库时记 `(role_v, methodology_v, rules_v, scope_v)` 组合,后处理可按维度 group 比较。

### B.3 拆解

| # | 任务 | 大小 | 依赖 |
|---|---|---|---|
| B1 | `PromptBlock` dataclass:`name / version / render(ctx) -> str`。把现有 `_system_prompt` 工厂拆成 5 块 | M | — |
| B2 | 每条 finding 落库时存 `prompt_digest_sha`(5 个 block version 的 hash)+ blocks 各自 version 字段 | S | B1 |
| B3 | 加 eval set 目录 `backend/data/ai_eval/<category>/`,每个 case = `(code.java, expected.json)`。CLI `python -m scripts.eval_prompts --category owasp_api02 [--prompt-version vN]` | L | B1 |
| B4 | Anthropic HTTP API 路径回归(条件:网关支持后):走 HTTP 才能拿 `cache_read_input_tokens`,在 finding metadata 加 `cache_hit_rate` | M | 网关变更 |
| B5 | 把 SkillLoader 60K cap 拆成「软目标 + 硬上限」+ clustering:相似 skill 取代表,而非 score 砍尾 | M | B1 |
| B6 | Few-shot example bank:每个 category 维护 2-3 个 confirmed finding 注入 prompt,作为 `<good>` 示范 | M | B1, B3 |
| B7 | Negative example bank:从 finding triage 状态(确认 FP)反流到 `NEGATIVE` block,自动更新 | L | DB triage 状态先做(在 D 里) |
| B8 | Prompt 全文落 audit log(可选 redact):一行一份,grep 排查回归 | S | B1 |
| B9 | `prompt_version` bump 自动化:CI 检测 PromptBlock 文件改动 → 要求 version 递增 + eval set 重跑 | M | B3 |

### B.4 验收

- 改一个 block,eval set 自动跑;precision / recall 走势进 PR 描述。
- finding 表里能查 `WHERE prompt_digest_sha = ?` 看哪批 finding 出自同一 prompt。
- AB 实验:对照组用 `methodology_v1`,实验组用 `v2`,跑同一个 service,看 finding 集合差异。
- Cache hit rate >70% 之后,平均 per-call latency 可控制在 15s 内(目前 25-30s)。

### B.5 顺序约束

B1 是基石。B2 是用法导入(没它,后面所有「比较 vN vs v{N+1}」都做不了)。B3 必须先有,否则改 prompt = 盲改。其它都依赖 B1+B3。

---

## C. 新引擎扩展:从「改 scan.py」到「pip install 后自动注册」

### C.1 当前痛点

- 加新引擎要改 5 处:`scan.py` 导入、`_build_default_engines` list、新建 `engines/<name>.py`、写 settings、写 README。
- 没法 OOT(out-of-tree)扩展 — 商业引擎、客户私有规则的引擎必须 merge 进主 repo。
- `ScanEngine` Protocol 太 thin,缺 `requires_compile / supported_languages / is_available() / version()` 等元数据。
- 非 Java 语言的 call-graph provider 都 fallback 到 stub(LanguageAwareCallGraphProvider 注册点空着) — 加 Python/JS/Go 也是同样的 scan.py 改一片。

### C.2 目标态

```python
# 外部包 scanner-plugin-codeguard
from gitlab_scanner.engines import register_engine, BaseEngine

@register_engine("codeguard")
class CodeGuardEngine(BaseEngine):
    name = "codeguard"
    version = "1.2.0"
    supported_languages = ("python", "go")
    requires_compile = False
    image = "registry/codeguard:1.2.0"   # 可选 — 容器化引擎

    async def scan(self, ctx: ScanContext) -> list[FindingInput]:
        ...
```

`pip install scanner-plugin-codeguard` → 启动期自动发现,pipeline.yml 写 `- codeguard` 即可用。

### C.3 拆解

| # | 任务 | 大小 | 依赖 |
|---|---|---|---|
| C1 | `BaseEngine` ABC + `EngineMetadata` dataclass(name/version/supported_languages/requires_compile/concurrency_safe)| S | — |
| C2 | `register_engine` 装饰器 + entry-point 发现(同 A6 复用机制)| M | A6 |
| C3 | 内置 7 引擎逐个迁移到 BaseEngine + register_engine,scan.py 不再硬编码 list | M | C1, C2 |
| C4 | Per-engine 启动期 health check(`is_available()` 失败 → 不注册 + WARNING),不阻塞主进程 | S | C1 |
| C5 | 容器化引擎 runner(`docker run --rm -v code:/src image scan` + stdin/stdout JSON 协议) — 给商业引擎留口子 | L | C1 |
| C6 | Finding schema normalizer:每个引擎可定义 `to_finding(raw)` 映射,内置常见格式(SARIF / Semgrep JSON / Trivy JSON)| M | C1 |
| C7 | LanguageAwareCallGraphProvider 加 Python(jedi / pyright LSP)/ JS(ts-morph)/ Go(`go/callgraph`)实现 — 每个独立 PR | L × 3 | — |
| C8 | Skill loader 抽 `SkillSource` Protocol:disk / remote API / project-local 三种实现 | M | — |
| C9 | Rules source 抽 `RulesSource` Protocol:master_rules / ASVS / 自定义 CSV → 同接口 | S | — |
| C10 | 引擎 template repo(cookiecutter)— 30 分钟拉起一个新 engine | S | C1-C3 |
| C11 | E2E 测:外部 dummy plugin(`tests/fixtures/plugin-dummy/`)用 `pip install -e` 注册,验证 pipeline.yml 引用得到 | M | C2, C3 |

### C.4 验收

- 引擎清单从 `scan.py` 注释里消失,改成 `python -m scanner list-engines` 输出。
- 一个 OOT 插件(test fixture)能在 1 个 pyproject + 1 个 py 文件内跑通。
- Python 项目能拿到非 stub 的 call-graph(从 Python `import` + LSP)。
- 商业引擎(假设 SonarQube 出 SARIF)能用容器化 runner 接进来,不需要懂 Python。

### C.5 顺序约束

C1 → C2 → C3 严格串行,核心改造。C4 / C8 / C9 是 C3 后的清理。C5 / C7 是后续扩展点。C10 / C11 是开发者体验。

---

## D. 我能想到的其他点(用户没提)

### D.1 Findings 跨 scan 持续追踪
- 当前每次 scan 视为独立 batch。同一 finding 在 commit 之间应该有「持续/新增/已修」三态。
- 需要 fingerprint 算法(file 路径 + 上下文 hash + rule_id),跨 scan 关联。
- DB 加 `finding_signature` 列,后处理跑 dedup。
- 影响 triage 工作量(operator 不重复看同一条),也让「修复率」指标可测。

### D.2 Triage 状态机
- 当前 finding 只有 `severity`,没人审过的 confirmed / FP / wontfix 状态。
- 加 `findings.triage_state ∈ (new, confirmed, fp, wontfix, fixed)` + `triage_note` + `triaged_by`。
- 简单 admin UI(可以是 FastAPI 自带 docs 起步,后期上 SPA)。
- FP 反流给 prompt(参考 B7)。

### D.3 多租户(可选,看是否要给别的小组用)
- 当前 `Service` 表没 `tenant_id`。要给别的部门用就得加。
- DB 改 + 中间件 + RBAC 三件套。

### D.4 Cost / token 可观测
- 每次 AI 调用应该有 input_tokens / output_tokens / cache_read_tokens 记录。
- 落 `ai_call_log` 表,可看 per-scan / per-service / per-category 花了多少。
- 关联 B4,网关切回 HTTP 后才能拿到。

### D.5 Replay 入口
- 规则升级 → 老代码不会自动回扫,只有等下次 push。
- 加 `python -m scripts.replay --since 2026-06-01 --category owasp_api02` 跑 Phase 5-7,不重 fetch 源码(用 codeql-db / 缓存)。
- 用于验证 prompt 改动对老 finding 的影响。

### D.6 引擎运行预算
- 用户能配 `max_scan_minutes=30`,超时按引擎优先级砍尾(AI engine 是最容易超时的,先砍它的低优先级 category)。
- 现在是「跑完为止」,4h scan 时 operator 走开了再回来看。

### D.7 Skill 选择算法升级
- 现在 5 维加权 (subdomain/MITRE/NIST/D3FEND/keyword)是 hand-tuned 权重。
- 装一个 small LM 做语义匹配(用 embeddings),或者 retrieval-augmented:把 skill 内容塞 vector store,query category 拿 top-N。
- 这是 B5 的延伸。

### D.8 SARIF 出口
- 落库 + JSON dump 是私有格式。SARIF 是 GitHub / GitLab / IDE 通用格式。
- 加 `--output sarif` flag,生成 SARIF 2.1 — operator 能直接传给 GitHub Code Scanning / GitLab Security Dashboard 看。

### D.9 引擎 / category coverage 看板
- 现在不知道「这个 service 的接口被覆盖了多少」。
- 在 DB 物化:`(service, interface, engine) → finding 计数 + scan 时戳`。
- 看板:哪些接口长期 0 finding(可能引擎挂了 / 接口没被发现)。

### D.10 增量 scan
- 当前每次 push 都全量扫,即使只改了 1 个文件。
- diff 走 GitLab API 拿改动文件路径,只把含改动的接口 / 相邻接口入 plans。
- AI 调用数能砍 80%+。
- 风险:有些 finding 跨文件(cross-service),不能完全只看 diff。

---

## 优先级建议

如果只挑 3 件事下个 sprint 做:

1. **A1 + A2 + A3**(组件化基石):后面所有改动都受益,不做会越改越乱。
2. **B1 + B2**(prompt slot 化 + 落版本):一旦 finding 数据库有 prompt 版本字段,后面所有 prompt 优化都能量化。
3. **D1**(findings 跨 scan 追踪):是 D2 triage / D5 replay / D10 增量 scan 三件事的前提。

C 系列(引擎扩展)在没有 OOT 引擎需求之前可以不急做,但 A 系列做完天然简化了 C。

---

## 不做的事(deliberately out of scope)

- 不打算造自己的 SAST 引擎 — 复用业界成熟方案 + AI 补盲。
- 不打算变 IDE 插件 — 这是 server-side 平台,本地用 CLI / API。
- 不打算做 fix 自动 patch:AI 给建议,人审 + 人改。AI 直接提 PR 风险太大。
- 不打算变 GitLab fork:接 webhook 即可,不深度集成 GitLab UI。
