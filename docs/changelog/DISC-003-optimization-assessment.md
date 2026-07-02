# 项目优化/增强空间评估(2026-07-02)

- **编号:** DISC-003
- **日期:** 2026-07-02
- **状态:** 已完成(评估;各项待用户排期)
- **类型:** 调研讨论
- **关联:** ADR-0016、FEAT-004/005/006、FIX-001、roadmap §A/§B/§D

## 需求背景

FEAT-002~006 + FIX-001 落地后,用户要求整体审视优化与增强空间。本评估基于**真实运行数据**(aam-parent 实扫 625 finding)与本轮开发中的实际观察,不是纸面清单。

## 发现(按优先级)

### P0 — 互证机制在真实数据上近乎失效(证据确凿)

> **2026-07-02 更新**:格式缺陷已由 [FIX-002](FIX-002-cwe-normalize-spotbugs-path.md) 修复(CWE 归一化 + spotbugs 路径)。但 SQL 预演证实:即便归一化,aam-parent 当前数据**仍是 0 对共址跨引擎发现**——`cross_type=0` 主要是**真实状态**(与复核判 26/27 误报互为印证),FIX-002 属预防性修复。原分析中"补 CWE 映射"一项**降级不做**:dependency_check/trivy 的 CVE 落在 jar/pom 路径,与代码类 finding 本就不可能同文件,补了也配不上。

aam-parent 625 条 finding → 600 组、**high=0、cross_type=0**。三个叠加根因:

1. **CWE 格式跨引擎不一致**:codeql 写 `CWE-022`(补零)、trivy 写 `CWE-22` —— 同一 CWE 因字符串比较永不相等。修法:`FindingInput` 归一化 cwe_id(去补零,统一 `CWE-<int>`),属唯一入口正面修复。
2. **两引擎完全无 cwe_id**:dependency_check(252 条)、spotbugs 全 NULL → 签名规则下永远孤证。修法:引擎适配层补 CWE 映射(spotbugs 的 Find-Sec-Bugs 规则本身带 CWE;dependency_check 的 CVE→CWE 可从 NVD 数据取)。
3. 修复 1+2 后仍需实测:file+line±5 对 AI(方法级行号)vs 工具(表达式级行号)是否过严,必要时按 (file, method) 粒度做第二档松匹配。

**影响**:互证置信度是 ADR-0016 的核心价值、也是复核 pass 的辅助信号,当前全部落空。建议列为下一个 FIX。

### P1 — Alembic 未接管生产库(FIX-002 排查时新发现,2026-07-02)

> **已修复 [FIX-003](FIX-003-alembic-deploy-bootstrap.md)**:镜像 COPY alembic.ini + 加 psycopg2-binary + entrypoint 幂等 bootstrap(既有 create_all 库 `stamp head` 采用,新库 `upgrade head`)。

镜像里**没有 `alembic.ini`**(Dockerfile 未 COPY),生产 PG **没有 `alembic_version` 表**——schema 由 `create_all` 建立,迁移从未在生产执行过。后果:任何 schema/数据迁移都只能手工 SQL,漂移风险随迭代累积。正面修法(单独 FIX):Dockerfile COPY `alembic.ini`;对既有库先 `alembic stamp` 基线再 `upgrade`;容器启动流程加迁移步骤。**注意不能盲目 `upgrade head`**——非 alembic 管理的库会建表冲突。

### P1 — GitLab token 缺失(运维阻塞项,需用户提供)

容器无 `GITLAB_ACCESS_TOKEN` → 私有仓库 API 全 404,除已缓存的 aam-parent 外**任何服务都拉不到源码**(webhook 触发同样受影响)。FIX-001 已把 admin 触发修到"有 token 即可用",token 本身只能由用户在 GitLab 生成(read_api + read_repository)并配进 `.env`。

### P1 — 复核裁决未暴露给控制台(FEAT-004 收尾件)

> **已修复 [FEAT-007](FEAT-007-findings-expose-verdict.md)**:`GET /admin/findings` 与 `/findings/{id}` 新增 `current_verdict`。

中低置信 FP 的"降权展示"依赖下游能看到裁决,但 `GET /admin/findings` 的 `FindingItem` **不含当前 post_process verdict** → omniapi 无法降权/标记。修法:列表/详情接口附 `current_verdict {verdict, confidence, layer}`(一次 join,代价小)。

### P2 — CodeQL JVM heap 无配置

> **已处理 + 诊断修正 [FIX-004](FIX-004-codeql-ram-knob.md)**:活体验证推翻原判断——`--ram` 不设 -Xmx,堆那行是**非致命性能警告**,安全套件本就正常;rc=2 真因是 **call-graph.ql 与 codeql 2.25.6 不兼容(`UNSUPPORTED_KIND: Table`)**,且因 memory provider 主力而无害。已加 `CODEQL_RAM_MB` 可调旋钮(default 0=auto,不强制)。新遗留见下。

实扫日志:AI-scope CodeQL 备胎查询失败 `rc=2 max heap size is only 1800 MB`(容器默认)。memory 主力在时无感,但 memory 匹配不到 handler 落到 CodeQL 时即失败 → 实际降级到整文件 Stub。修法:新增 `CODEQL_RAM_MB` 配置,传 `--ram` 给 codeql 命令(engine + provider 两处调用点走同一配置)。

### P2 — CodeQL call-graph.ql 与 codeql 2.25.6 不兼容(FIX-004 实测发现)

`ai/codeql_provider` 的 `data/codeql_queries/java/call-graph.ql` 在 codeql 2.25.6 报 `Unknown kind "Table" [UNSUPPORTED_KIND]` → 该 provider 恒失败降级 Stub。**当前无害**(Java/Kotlin 调用链由 MemoryCallGraphProvider 主力覆盖)。后续二选一:更新查询元数据适配新版 select 语法,或退役 CodeQL 调用链 provider(memory 已覆盖)。低优先级。

### P2 — scan 层 verifier 结果存储双轨

> **已修复 [REFACTOR-001](REFACTOR-001-verifier-verdict-unification.md)**:scan 裁决改写 `finding_verdicts(layer='scan')`,verifier-stats 改查表,加性回填迁移;`raw_output['verifier']` 不再作为写入/查询源。

scan 层 AI 自证结果存在 `raw_output['verifier']`(JSON 内嵌),post_process 存 `finding_verdicts` 表——同类信息两套存储,`verifier-stats` 端点只能解析 JSON。长期应统一到 `finding_verdicts(layer='scan')`(schema 本就预留),消除双轨;涉及 AIEngine 写入路径 + verifier-stats 改查表,建议单独 PR。

### P3 — 路线图既定后续(顺序已定,不重复论证)

- **A2/A3/A4**:引擎/pre-scan 包 Stage + pipeline.yml(A1 原语已备,FEAT-006)。
- **B1/B2**:prompt 5-slot 化 + `prompt_digest_sha` 落 finding(复核 pass 已落 `prompt_version`,B 段可对齐)。
- **D1**:跨 scan finding 追踪(dedup_key 已稳定,是 D2/D5/D10 前提)。
- **D4**:LLM cost 可观测(复核 pass 上线后单扫 LLM 调用量 ×2,更需要)。

### P3 — 小项(顺手修)

- `source.py` tar `extractall` 无 `filter=` → Python 3.14 将拒绝(现 DeprecationWarning),加 `filter="data"`。
- `MEMORY_GRAPH_CACHE_MAX_PROJECTS` 淘汰目前只在建新图后触发,重启清空已兜底,暂无问题——观察即可。

## 讨论过程

- 评估只收录**有运行证据或代码证据**的项;纯猜测(如"并发调优")不列。
- P0 互证修复被判定为最高价值:它同时提升 finding 置信度与复核 pass 的信号质量,且修法明确(归一化 + 补 CWE 映射),属正面修复非补丁。

## 验证方式

各项落地时按对应 FIX/FEAT 流程验证;P0 验收基准:aam-parent 重跑互证后 `cross_type > 0` 且 `CWE-022`/`CWE-22` 类配对出现在同组。
