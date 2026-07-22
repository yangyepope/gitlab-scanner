# 项目协作规则

> 本文件结构:**项目速览**(框架 / 技术 / 语言,先看这个建立坐标系)→ 三层规则。
> **第一层**(Karpathy Guidelines)是写代码时的底层行为准则,**任何任务都必须先满足**。
> **第二层**(项目过程规则)是本项目特有的文档 / 变更 / 修复纪律,在不与第一层冲突的前提下遵守。
> **第三层**(工程最佳实践)是针对本项目技术栈的写法约定。
> 概念/术语看 [CONTEXT.md](CONTEXT.md);架构决策看 [docs/adr/](docs/adr/);操作手册看 [docs/ops/](docs/ops/);**debug / onboarding 先看 [docs/sop/](docs/sop/)**。

---

# 项目速览:框架 / 技术 / 语言

> 这是一个 **API 为基准的 GitLab 集成安全扫描平台**:接收 GitLab webhook → 识别受影响的服务 → 通过 GitLab API 拉源码 → 多引擎 SAST + AI 扫描 → 结果落库并推送到流量采集平台(**纯记录、不阻断**)。

## 语言与运行时

- **Python ≥ 3.11**(全异步 async/await)。
- 代码主体在 [backend/](backend/),遵循 [fastapi/full-stack-fastapi-template](https://github.com/fastapi/full-stack-fastapi-template) 的分层约定。

## 核心框架与库

| 领域 | 技术选型 |
|------|----------|
| Web 框架 | **FastAPI** ≥0.110 + **uvicorn[standard]**(ASGI) |
| 数据建模 / 校验 | **Pydantic v2** + **pydantic-settings**(`BaseSettings` 读环境变量) |
| ORM | **SQLAlchemy 2.0 异步**(`Mapped` / `mapped_column` 风格) |
| 数据库 | 生产 **PostgreSQL 16** (asyncpg);本地开发 **SQLite** (aiosqlite) |
| 迁移 | **Alembic**(`backend/app/db/migrations/`) |
| HTTP 客户端 | **httpx**(异步),重试用 **tenacity** |
| 配置数据 | **PyYAML**(服务组 manifest) |
| 测试 | **pytest** + **pytest-asyncio**(`asyncio_mode=auto`) |
| 容器化 | **Docker** + **docker-compose**(scanner / postgres / nvd-sync 三服务) |

## 扫描引擎(可插拔,`backend/app/services/engines/`)

每个引擎实现统一的 `ScanEngine` Protocol,默认引擎集合:

- **SemgrepEngine**(Python 包,内置规则) · **TrivyEngine**(容器/依赖 CVE) · **TrufflehogEngine**(密钥) · **DependencyCheckEngine**(OWASP,NVD CVE) · **CodeQLEngine**(数据流) · **SpotBugsEngine**(+FindSecBugs,Java 字节码)
- **AIEngine**:以 Anthropic Claude 为主扫描引擎(ADR-0014),`ai_sonnet` + `ai_opus` 双 pass(ADR-0016 跨引擎互证提升置信度)。
- 二进制工具(trivy/trufflehog/codeql/spotbugs/dependency-check)由 [bin/install-tools.sh](bin/install-tools.sh) 安装;每个引擎有 `*_OPTIONAL=true`,缺二进制时降级为 `skipped` 而非整体失败。

## LLM 接入

- 模型:分类用 `claude-haiku-4-5`,扫描用 `claude-sonnet-4-6` + `claude-opus-4-8`。
- 两种鉴权(按 token 前缀自动识别):直连 Anthropic API(`x-api-key`)或企业网关 OAuth(`Authorization: Bearer` + `LLM_API_BASE`)。
- 网关 User-Agent 受限时,临时走 `claude` CLI subprocess(`LLM_CLIENT_TYPE`)。

## 目录结构(working tree 以 backend/ 为准)

```
backend/app/
├── api/         FastAPI 路由 (health / webhook / admin) + deps
├── core/        Settings (core/config.py) + 日志
├── models/      Pydantic 领域模型 (ChangeEvent / ServiceChange / ScanTask ...)
├── services/    业务逻辑:parser → mapper → coordinator → group_scheduler
│   │              → source(GitLab 拉源码) → scan(RealScanner 编排)
│   └── engines/ 可插拔扫描引擎(见上),ai/ 子包含 skills/verifier/scope
├── db/          SQLAlchemy models / session / migrations(Alembic)
└── tests/       pytest(按 api / services / db 分目录)
```

## 运行时主链路

```
GitLab webhook ──parser──▶ ChangeEvent ──mapper──▶ N×ServiceChange
   ──coordinator(ScanTask 状态机:QUEUED→RUNNING→COMPLETED,带 dedup_key / supersession_key)──▶
   ──source(GitLab API 拉源码)──▶ RealScanner(提取 → 多引擎并发 → DB 写入)
```

关键设计:**以接口为扫描基准**(ADR-0005)、**多引擎互证**(ADR-0016)、**AI 为主引擎**(ADR-0014)、**纯记录不阻断**。

---

# 第一层:Karpathy Guidelines(优先级最高)

> 来源:[multica-ai/andrej-karpathy-skills](https://github.com/multica-ai/andrej-karpathy-skills) — 原文照搬,不要本地化解读。
> **Tradeoff:** These guidelines bias toward caution over speed. For trivial tasks, use judgment.

## 1. Think Before Coding

**Don't assume. Don't hide confusion. Surface tradeoffs.**

Before implementing:
- State your assumptions explicitly. If uncertain, ask.
- If multiple interpretations exist, present them - don't pick silently.
- If a simpler approach exists, say so. Push back when warranted.
- If something is unclear, stop. Name what's confusing. Ask.

## 2. Simplicity First

**Minimum code that solves the problem. Nothing speculative.**

- No features beyond what was asked.
- No abstractions for single-use code.
- No "flexibility" or "configurability" that wasn't requested.
- No error handling for impossible scenarios.
- If you write 200 lines and it could be 50, rewrite it.

Ask yourself: "Would a senior engineer say this is overcomplicated?" If yes, simplify.

## 3. Surgical Changes

**Touch only what you must. Clean up only your own mess.**

When editing existing code:
- Don't "improve" adjacent code, comments, or formatting.
- Don't refactor things that aren't broken.
- Match existing style, even if you'd do it differently.
- If you notice unrelated dead code, mention it - don't delete it.

When your changes create orphans:
- Remove imports/variables/functions that YOUR changes made unused.
- Don't remove pre-existing dead code unless asked.

The test: Every changed line should trace directly to the user's request.

## 4. Goal-Driven Execution

**Define success criteria. Loop until verified.**

Transform tasks into verifiable goals:
- "Add validation" → "Write tests for invalid inputs, then make them pass"
- "Fix the bug" → "Write a test that reproduces it, then make it pass"
- "Refactor X" → "Ensure tests pass before and after"

For multi-step tasks, state a brief plan:
```
1. [Step] → verify: [check]
2. [Step] → verify: [check]
3. [Step] → verify: [check]
```

Strong success criteria let you loop independently. Weak criteria ("make it work") require constant clarification.

**These guidelines are working if:** fewer unnecessary changes in diffs, fewer rewrites due to overcomplication, and clarifying questions come before implementation rather than after mistakes.

---

# 第二层:本项目过程规则

---

## 文档规则(必须遵守)

所有过程文档必须放在 `docs/` 目录下,**禁止放在项目根目录**。
如果文件名可能重复(如 `CONTEXT.md`),使用更具体的名称(如 `CONTEXT-glossary.md`、`CONTEXT-api.md`)。

`docs/` 下的约定子目录:
- `docs/features/` — 功能设计文档,每个功能一份,长期维护(母版 `docs/features/_TEMPLATE.md`)
- `docs/changelog/` — 变更日志,需求讨论、功能开发、Bug 修复、运维操作(母版 `docs/changelog/_TEMPLATE.md`)
- `docs/bugs/` — Bug 防复发知识库,一类 bug 一份「根因 + tripwire + 关联规则」(母版 `docs/bugs/_TEMPLATE.md`)
- `docs/adr/` — 架构决策记录,重大决策(如代码生成框架选型)在此沉淀
- `docs/ops/` — 操作手册(启停、排错、灾备)
- `docs/architecture/` — 整体架构说明

---

## 需求 / 讨论沉淀规则(必须遵守)

**每次与用户沟通产生的需求、方案讨论、技术决策,都必须落到 `docs/` 中,不允许只存在于对话里。**

- **需求 / 方案讨论 / 选型** → `docs/changelog/` 建 `DISC-{编号}-{描述}.md`,记录:讨论了哪些方案、为什么选当前方案、被否决方案的原因。
- **确定要做的功能** → 见下方《功能文档规则》,在 `docs/features/` 建/更新功能文档。
- **每次实现/修改/修复完成** → 见下方《变更日志规则》,在 `docs/changelog/` 建变更日志。

判断标准:如果这次沟通产生了"以后还需要知道的信息"(为什么这么设计、为什么不那么做、踩了什么坑),就必须写进 `docs/`,而不是留在聊天记录里。

---

## 功能文档规则(必须遵守)

每次进行功能新增、功能优化、Bug 修复时,除了 `docs/changelog/` 的变更日志外,还必须在 `docs/features/` 下维护对应的功能设计文档:

**母版:[docs/features/_TEMPLATE.md](docs/features/_TEMPLATE.md)。新建功能文档一律复制母版改写,不要凭记忆手搓小节。**

- **新功能**:复制 `_TEMPLATE.md` 为 `docs/features/{功能名}.md`,填齐母版各小节:
  - 需求背景
  - 数据结构 / 数据库设计(表结构 / 字段 / Alembic 迁移文件路径)
  - 配置项(Settings 字段 + 默认值,须与 `.env.example` 对齐)
  - 接口列表(路径 / 方法 / 参数 / 返回值 / 鉴权)
  - 与其他模块 / 扫描引擎的交互说明(含失败降级行为)
  - 影响范围 / 验证方式
  - **不适用的小节写"无",不删小节**("无 DB 变更"本身是信息)。
- **功能优化 / 修改**:更新对应的 `docs/features/{功能名}.md`,在文末《修改记录》追加一行,不新建文档。
- **接口变更**:同步更新相关文档的接口部分。
- **数据结构变更**:文档中标注 Alembic 迁移文件路径和字段说明。

文档命名示例:`docs/features/source-sync.md`、`docs/features/checkpoint-resume.md`。

---

## 变更日志规则(必须遵守)

每次完成以下操作时,必须在 `docs/changelog/` 下新建一个 Markdown 文档记录。

### 触发条件
- 实现了新功能或修改了已有功能
- 修复了 Bug
- 进行了数据变更、数据清理等运维操作
- 进行了重要的需求讨论或技术方案决策
- 安装 / 升级了工具或依赖

### 文档命名规则
`{前缀}-{编号}-{描述}.md`

| 前缀 | 含义 | 示例 |
|------|------|------|
| `FEAT-` | 新功能 | `FEAT-002-checkpoint-resume.md` |
| `FIX-` | Bug 修复 | `FIX-001-nvd-sync-timeout.md` |
| `OPS-` | 运维操作 | `OPS-004-database-backup.md` |
| `DISC-` | 调研讨论 | `DISC-002-ai-engine-selection.md` |
| `REFACTOR-` | 重构优化 | `REFACTOR-001-rules-loader.md` |

编号在同一前缀下递增,查看 `docs/changelog/` 现有文件确定下一个编号。

### 文档模板

**母版:[docs/changelog/_TEMPLATE.md](docs/changelog/_TEMPLATE.md)。新建变更日志复制母版改写。** 结构:

```markdown
# {标题}

- **编号:** {前缀}-{编号}
- **日期:** {YYYY-MM-DD}
- **状态:** 已完成 / 进行中 / 已废弃
- **类型:** 新功能 / Bug修复 / 运维操作 / 调研讨论 / 重构优化
- **关联 PR / Issue:** (可选)

## 需求背景 / ## 讨论过程 / ## 技术实现 / ## 验证方式
```

按类型取舍小节(纯讨论 DISC- 可只留《需求背景》《讨论过程》)。

### 索引更新
每次新增文档后,同步更新 `docs/changelog/README.md` 的文档索引(一行一条:编号 + 标题链接 + 一句话摘要)。

---

## Bug 修复后必须沉淀规则(必须遵守)

每次修复 bug 后,必须完成以下步骤,以防同类问题再反复出现。

### 0. 必须正面修复,禁止临时补丁
修复必须落到手动的业务模块、数据结构、接口契约、数据库 / Alembic 迁移、文档上一次性收敛。
**禁止**只在某个调用点加分支、只隐藏报错、只绕过校验、只改当前环境文件、只让当前复现场景通过。
凡是发现旧字段、旧参数、旧状态、旧文档与新语义冲突,必须同步清理或明确迁移,不留"双轨逻辑"。

> **正面修复优先级高于最小改动**:最小改动只能用于不改变语义的局部实现细节;
> 不能用来保留过时字段、过时参数、过时状态或过时文件。

### 1. 分析根因,不只是修现象
每个 bug 修完后,问"为什么会发生?",找到根因(数据结构设计错误、状态管理混乱、异步竞态、
缺少边界检查、文档与实现脱节等),而不只是打补丁消除表象。

### 2. 把根因沉淀为规则,写入 CLAUDE.md
- 规则格式:`**N. 规则名**` + 一句话说明 + 具体场景 / 反例(可选)
- 写入位置:对应类型的规则区域,新类型问题新建区域。

### 3. 建 Bug 防复发档案(`docs/bugs/`)
复制母版 [docs/bugs/_TEMPLATE.md](docs/bugs/_TEMPLATE.md) 建 `BUG-{编号}-{描述}.md`,沉淀「根因(架构级)+ 复发防线 + 关联规则」:
- 与 `docs/changelog/FIX-` 分工:FIX 记录**一次修复的过程**,BUG 沉淀**一类问题的防线**——不复述,互相链接。
- **必须有至少一条可执行的复发防线(tripwire)**:回归测试 / grep 断言 / 入口不变量,让"再犯"被机器自动抓到,不靠人记得。
- 若新 bug 与已有 BUG 同根因 → 不新建,在旧档案《复发记录》追加,并说明防线为何没拦住。
- 同步更新 `docs/bugs/README.md` 索引。

### 强制检查
**每次 bug 修复完成后,在回复用户"修复完成"之前,必须先确认已完成:**
1. 根因分析 + 规则沉淀写入 CLAUDE.md(如果属于通用规则)
2. `docs/changelog/` 变更日志(FIX-)
3. `docs/features/` 对应功能文档已更新
4. `docs/bugs/` 防复发档案已建/追加(含至少一条 tripwire),并更新其 README 索引

跳过任一步直接回复,即违反本规则。**用户不应需要提醒这件事。**

### 补丁式 vs 正面修复对照(自检表)
| 补丁式(应避免) | 正面修复 |
|---|---|
| 在调用点加 `if` 绕开问题 | 把校验/约束下沉到唯一入口(服务层 / 数据层) |
| 前端字典包含后还做前端兜底 | 后端按业务语义命名,前端字典天然复用 |
| 多个 handler 各 copy 一份兜底 | 抽提到唯一可复用函数 |
| 只改当前在跑的环境文件 | 同步所有环境文件 + 迁移区分 |
| 保留旧字段 + 新字段双轨 | 删旧字段或明确迁移,单一数据源 |

---

## 代码修改安全规则(必须遵守)

### 修改前
1. **影响范围分析**:修改任何函数 / 组件前,先 grep 查引用,列出影响范围。
2. **数据结构重构必须扫描所有派生状态**:重构核心数据结构(如 `scan_runs`、`findings`、`interfaces` 表)后,grep 所有引用旧结构的地方逐一同步,包括 Alembic 迁移、Pydantic models、SQL 查询。
3. **只改需要改的部分**:不顺手重构周围代码,不"顺便优化"无关代码。
4. **引用前先确认存在**:引用数据字段 / 配置项前,先确认它真的存在(避免静默失败、`getattr(x, "y", None)` 掩盖问题)。

### 修改后
1. **测试运行**:有测试的模块改完必须跑 `cd backend && pytest`,改了具体模块时优先跑该模块路径下的测试以加速反馈。
2. **回归检查**:改动涉及核心链路(scan 流水线、source sync、AI 引擎、checkpoint)时,验证关联功能未受影响,不能只验证 happy path。
   要专门验证空数据 / 持续失败 / 边界 / 并发等场景。
3. **Docker 路径变更**:改了 `docker-compose.yml`、`Dockerfile` 或 `requirements`,必须 `docker compose build scanner && docker compose up -d scanner` 实际起一遍,不能只靠 dry-run。

### 交付标准
- 不能把"请用户手动执行某步"作为主要交付方案,手动步骤只能作为提示 / 兜底说明。
- "测试通过 + 进程启动"不等于"功能正确"——必须有实际行为验证(curl healthz、看 scan_runs 表、看日志)。

---

## 部署 / 多环境规则(权重保留)

**任何变更必须在闭环步骤中同步到所有环境文件。** 只要存在多份环境 / 配置文件
(如 `.env` / `.env.example` / dev / prod 两套 compose、nginx 配置),任何修复 / 功能 / 配置变更
必须同时更新全部;禁止只改当前在跑的那一份——漏改的文件在切换环境或新机器部署时会行为不一致。

本项目当前需要关注的多份配置:
- `.env` 与 `.env.example`(凡新增环境变量,两者都要加)
- `docker-compose.yml` 中 `scanner` 与 `nvd-sync` 两个 service(共享镜像,但环境变量、挂载需各自维护)
- `backend/app/config.py` 中的 Settings 字段必须与 `.env.example` 对齐

---

## 协作偏好(与用户对话纪律)

- **问答对话优先**:不确定先问,不要凭猜测就开干;但 auto mode 下能合理推断的不必反复确认。
- **不写死配置**:除非用户明确要求,不要把魔法数 / 服务名 / 端口硬编码在代码或文档里。
- **文档只写已确认内容**:不要在文档中提前承诺还在讨论中的方案。
- **不简化、不设无谓上限**:要做就做完整;确认过的事不再问第二次。
- **简短沟通**:除非用户问详细方案,默认给短答案 + 改动定位,不写大段总结。

---

# 第三层:工程最佳实践(本项目技术栈)

> 这一层是把上面的技术栈落到具体写法。与第一/二层冲突时,以第一/二层为准。

## 异步优先(Python async)

1. **全链路 async**:I/O(GitLab API、DB、子进程、LLM 调用)一律 `async`,禁止在协程里调用阻塞库。需要阻塞调用时用 `asyncio.to_thread` / `run_in_executor`,不要直接 `requests` / `time.sleep`。
2. **必须响应取消**:Scanner / 引擎里的长任务必须正确传播 `asyncio.CancelledError`(supersession 会取消旧任务),`except Exception` 不能吞掉 `CancelledError`。
3. **并发有界**:并发拉源码 / LLM / 引擎调用走配置项上限(`MAX_CONCURRENT_PULLS`、`*_CONCURRENCY`),用 `asyncio.Semaphore`,不要无界 `gather` 打爆下游。
4. **长任务持久状态必须在所有出口收敛**(FIX-006 沉淀):凡"入口置 in-progress、结尾置 done"的持久状态行(如 `scan_runs`),其驱动函数必须在**成功 / 异常 / 取消**三条出口都显式落到终态——不能只在 happy path `close_run`,否则失败会留下 `running` 孤儿,只能靠外部兜底(下次触发 abort / 心跳 sweeper 超时)兜,读起来像卡死。取消(supersession)可按业务保留给上游兜底,但须在代码注释写明理由。**进程崩溃/重启是第四条出口**(FIX-009 沉淀):进程被 kill 时没有任何 except/finally 能跑,行必然留 `running`;因此**启动时必须对账**——新进程一启动就把残留的 `running` 行判为孤儿(它不可能属于刚起的进程),立刻收敛为 `interrupted`(别等 30 分钟 sweeper),并按断点(`ai_plan_runs`/`interface_risk_runs`)自动续跑,否则重启一次就静默丢一次在跑的扫描。
5. **终态行不可再被进度写入污染;进度展示由后端单一权威推导**(FIX-010 沉淀):① 一旦某行进入终态(`timed_out`/`failed`/`aborted`/`completed`),所有"打进度"的写(`mark_phase_done`/`mark_engine_done`/`set_current_stage`)必须 `status != "running"` 就 no-op——否则被 sweeper 提前 reap 的活体扫描会继续打 phase,产生"已超时却每一步都 ✓"的自相矛盾。② 进度清单不许前端各自按状态**猜** ✓;由后端从 `status + current_stage` 一处推导出逐阶段状态(done/running/failed/pending),终态时卡住那步是 `failed`、其后是 `pending`。派生视图与状态字段冲突 = 状态机漏了一条出口或多处各推一套。

## FastAPI

1. 路由薄、`services/` 厚:Controller 只做参数校验 + 调 service,业务逻辑不写在路由函数里。
2. 依赖注入走 [api/deps.py](backend/app/api/deps.py)(DB session、鉴权 token),不要在路由里手搓 session。
3. webhook 校验用 `hmac.compare_digest`(防时序攻击),不是裸 `==`(见 CONTEXT.md)。

## Pydantic v2 / 配置

1. 所有外部输入(webhook payload、manifest、引擎输出)先过 Pydantic 模型再进业务逻辑;下游只看归一化对象(如 `ChangeEvent`),不碰原始 JSON。
2. 配置只从 [core/config.py](backend/app/core/config.py) 的 `Settings` 读,**不在代码里硬编码** 端口 / 服务名 / 路径 / 魔法数(见协作偏好)。新增配置项必须同步 `.env.example`(见多环境规则)。
3. 用 v2 写法:`field_validator` / `model_validator` / `Field(...)`,不要 v1 的 `@validator` / `class Config`。
4. **响应模型新增/改字段,必须同步该模型的所有手写构造点**(FIX-012/BUG-005 沉淀):同一个响应模型(如 `FindingItem`)常在多个 handler 里手写 `Model(...)` 构造。给它加一个**必填**字段(哪怕类型是 `X | None`,只要没默认值就是必填),只改一处、漏改另一处,会在特定数据路径(如"有 findings 的接口详情")才 `ValidationError` 500,happy path 长期掩盖。能收敛到单一构造入口最好;不能则新增字段时 grep 所有 `Model(` 构造点逐一对齐,并补一条覆盖该数据路径的回归测试。

## SQLAlchemy 2.0(异步)

1. 用 2.0 风格:`Mapped[...]` + `mapped_column()`,`select()` + `await session.execute()`,不用 legacy `Query`。
2. session 生命周期由依赖 / `session_factory` 管理,用 `async with`;不要跨请求复用 session。
3. **schema 变更必须配 Alembic 迁移**,且同步 `db/models.py` 与所有引用旧字段的查询(见代码修改安全规则);不留双轨字段。
4. **新增表必须进迁移史,不能只靠 `create_all`**(FIX-005 沉淀):`Base.metadata` 里的每张表都要有对应的 `create_table` 迁移,否则新机器 `alembic upgrade head` 建不出该表,且后续 FK 到它的迁移会在 Postgres 上直接失败。防线:`app/tests/db/test_migrations_match_models.py` 断言 `upgrade head` 建出的表集 == 模型表集,漏一张就红。历史上 `create_all` 建的表若要补进迁移史,插到"第一个引用它的迁移之前"并做幂等(`inspect().get_table_names()` 存在即跳过),避免打挂已 `stamp` 的现网库。

## 扫描引擎(插件)

1. 新引擎实现 `ScanEngine` Protocol,挂进 `RealScanner._build_default_engines`,**不要散落判断**。
2. 引擎隔离:子进程调用必须带 **timeout**(用对应 `*_TIMEOUT_SECONDS`),失败 / 超时 / 输出异常时返回 `skipped`/`error` 结果而非抛穿整个扫描。
3. 加 `*_OPTIONAL` 开关,二进制缺失时优雅降级。重型构建产物(CodeQL DB、Java `target/classes`)在引擎间共享,**同一服务不重复构建**。
4. 引擎输出统一收敛为 `FindingRow`,跨引擎同一问题靠互证机制提升置信度(ADR-0016),不要各引擎各写一套结果格式。
5. **身份字段必须在唯一写入口归一化**(FIX-002 沉淀):参与 dedup / 互证 / 归因匹配的字段(`cwe_id`、`file_path`)由 `upsert_finding` 统一归一化(如 `normalize_cwe`),引擎适配层必须产出**仓库相对路径**(SpotBugs 等字节码引擎的包路径要先解析);禁止各引擎带着自家格式直写 DB——字符串比较的匹配机制会静默失效。
6. **跳过/续跑不得产生静默覆盖缺口**(FIX-007/008/011、BUG-003 沉淀):任何为省算力/token 的"跳过 / 续跑 / 失败短路"分支,不许"沉默地不处理"。要么落一条**可区分的标记**(失败/跳过原因,如复核失败写 `needs_review` 而非 `continue`),要么其**去重/续跑键包含所依据的逻辑版本**(如风险分级 resume 键用 `CLASSIFY_VERSION`=提示词+预过滤正则指纹,逻辑一改旧数据自动失效重判)。判据:"从未处理""处理了但失败(应重试)""按旧逻辑处理过(应重判)"三种状态必须可区分——安全扫描里把它们压成"没有记录"=可能漏判真漏洞而无人知。**续跑键所标的"完成"必须是完整完成**(FIX-011):若某条持久化数据(如 AI finding 的 scan 裁决 / interface 归属 / run_id)被留在续跑边界之外的**后一步**去写,run 在两步之间挂掉就会让"已标 completed 的 plan"实际缺数据、且续跑跳过永不补——把"落库"与"标完成"收敛进**同一事务**,别拆两段。
7. **每个引擎的 `engine_name` 是唯一身份,三处必须一致**(FEAT-028 沉淀):引擎标识用于 `findings.engine`、`scan_engine_runs.engine_name`、引擎目录(`GET /engines`)、resume 的 `engines_completed`、成本聚合——必须是**同一个值**。每个引擎类须暴露 `engine_name` 类属性(= 模块 `ENGINE_NAME` 常量,如 `"semgrep"`);禁止让 `scan.py` 回退到类名(`"SemgrepEngine"`)——那会让 findings 用常量名、cost 用类名,前端按引擎聚合时静默对不上(双轨)。防线:`app/tests/services/engines/test_catalog.py::test_engine_catalog_matches_roster` 构造真实引擎集断言每个 `engine_name` 都在目录里,新引擎漏配即红。

## LLM 调用

1. 走统一 client(`engines/ai/client.py`),鉴权模式按 token 前缀自动识别,不在调用点写死 header。
2. 模型 ID 从 `Settings` 读(`AI_ENGINE_MODEL` 等),换模型只改配置。
3. LLM 输出不可信:必须经 verifier / schema 校验落地,prompt 注入边界要防(参考 `data/skills/` 安全知识)。

## 测试

1. 改了 `services/` / `db/` 必须 `cd backend && pytest`,优先跑对应路径加速反馈(见代码修改安全规则)。
2. 异步测试用 `pytest-asyncio`(`asyncio_mode=auto`,直接 `async def test_*`)。
3. 必测边界:空数据、引擎持续失败、取消 / supersession、去重、并发——不能只验 happy path。外部依赖(GitLab API / LLM / 子进程)用 fake / stub,不打真实网络。

---

# 常用命令(速查)

> 除特别说明,Python 相关命令都在 `backend/` 目录下执行;Docker 命令在仓库根目录。

## 本地开发

```bash
# 一次性:装依赖(含测试)+ OSS 扫描工具
cd backend && pip install -e ".[test]"
../bin/install-tools.sh          # 装 trivy/trufflehog/codeql/spotbugs/dependency-check(可选)
source ../bin/env.sh             # 把工具路径导进当前 shell

# 起服务(热重载)
uvicorn app.main:app --reload    # 默认 http://localhost:8000
curl http://localhost:8000/healthz   # {"status":"ok","services_loaded":N}
```

## 测试

```bash
cd backend
pytest                                   # 全量
pytest app/tests/services/test_scan.py   # 单文件(改了具体模块时优先)
pytest -k mapper                         # 按名字过滤
pytest -x -q                             # 首个失败即停
```

## 数据库 / Alembic(在 `backend/` 下,`alembic.ini` 在此)

```bash
alembic upgrade head                          # 应用迁移到最新
alembic revision --autogenerate -m "描述"      # 改了 db/models.py 后生成迁移
alembic downgrade -1                          # 回退一步
alembic current / alembic history             # 查看当前版本 / 历史
```

## Docker(仓库根目录)

```bash
cp .env.example .env             # 首次:填 WEBHOOK_SECRET / GITLAB_ACCESS_TOKEN ...
docker compose up -d             # 起 scanner + postgres + nvd-sync
docker compose logs -f scanner   # 跟日志
docker compose build scanner && docker compose up -d scanner   # 改了 Dockerfile/requirements 后重建
docker compose down              # 停(加 -v 连数据卷一起删,慎用)
```

## 端到端自测

```bash
bash scripts/dev_curl.sh         # 本地 webhook → 扫描 全链路 curl 测试
```
