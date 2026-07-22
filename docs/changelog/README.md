# Changelog Index

> 每次新增 `FEAT-` / `FIX-` / `OPS-` / `DISC-` / `REFACTOR-` 文档后,在下面追加一行。
> 一行一条:`- [编号 标题](文件名.md) — 一句话摘要`。

## FEAT — 新功能

- [FEAT-001 创建项目 SOP 文档](FEAT-001-create-sop.md) — 把 webhook 自动扫描和 audit-* 手工审计两条 8 阶段流水线落到 `docs/sop/`,每 phase 固定 6 字段
- [FEAT-002 MemoryCallGraphProvider](FEAT-002-memory-call-graph-provider.md) — codebase-memory 图谱作 Java AI scope 主调用链(CodeQL 退备胎、Stub 兜底),结构分析不替代污点扫描
- [FEAT-003 codebase-memory 图缓存治理](FEAT-003-memory-graph-cache-governance.md) — 图 `.db` 经 HOME 注入迁到受管卷、启动清空、LRU 上限,治单例 provider 缓存在长命容器里只增不减
- [FEAT-004 AI 复核 pass 过滤工具误报](FEAT-004-ai-finding-review.md) — post-process 复核 SAST finding:调用链可达性 + 反驳提示词出 post_process 裁决,高置信 FP 自动关闭(ai_false_positive),全局关 + admin /scan 可 per-scan 触发
- [FEAT-005 finding-review-stats 观测端点](FEAT-005-finding-review-stats.md) — 聚合 post_process 裁决(FP 率/自动关闭/按引擎),供控制台长期观测、校准 autoclose 阈值
- [FEAT-006 Pipeline 原语(路线图 A1)](FEAT-006-pipeline-primitives.md) — Stage Protocol + ScanContext + Pipeline 顺序/并行 driver,纯新增未接线,组件化基石
- [FEAT-007 findings 接口暴露复核裁决](FEAT-007-findings-expose-verdict.md) — `/admin/findings`(列表+详情)新增 current_verdict,让中低置信 FP 降权在控制台落地
- [FEAT-008 运行时可配置(平台可改配置,热加载)](FEAT-008-runtime-config.md) — `app_config` 表 + `/admin/config` GET/PUT/DELETE;setattr 回 settings + 失效 RealScanner 单例,不重启生效;startup 期加载 DB 覆盖
- [FEAT-009 成本指标(AI token + 每引擎耗时)](FEAT-009-cost-metrics.md) — `scan_engine_runs` 表 + `/admin/cost-stats`;修 claude_cli 丢 token,AIEngine/verifier/review/risk 汇总回传,引擎循环计时写行
- [FEAT-010 扫描运行心跳 / 超时兜底](FEAT-010-scan-heartbeat.md) — `scan_runs.last_heartbeat` 列 + 每扫描心跳任务 + lifespan 后台清扫,进程死亡卡 `running` 的运行自动收敛为 `timed_out`
- [FEAT-011 扫描运行详情 / 当前步骤 / 实时进度](FEAT-011-scan-progress.md) — `scan_runs.current_stage` 列 + 阶段边界打点 + 单次运行详情接口(current_stage/心跳/逐引擎),供控制台点服务名看"当前扫描过程"
- [FEAT-012 源码缓存管理](FEAT-012-source-cache-management.md) — 查看/删除每个服务已拉取的代码 hash(FS 缓存)+ 删除时清该 sha 续跑标记(不删 findings)+ 重扫;`GET/DELETE /api/admin/services/{name}/source-cache[/{sha}]`
- [FEAT-013 findings 最近 N 次扫描过滤](FEAT-013-findings-recent-runs.md) — `findings.last_seen_scan_run_id` 记录最后观测 run + `/admin/findings?recent_runs=N`;名额只在「真正产出过 finding 的扫描」里数,失败空扫不占位
- [FEAT-014 扫描并发上限可配置](FEAT-014-max-concurrent-scans.md) — coordinator 唯一入口加跨服务并发闸门 + `MAX_CONCURRENT_SCANS`(默认 1=一个一个扫),live 读可经 `/admin/config` 运行时调、不重启;排队中被 supersede 安全落 CANCELLED
- [FEAT-015 控制台显示当前引擎已运行多久](FEAT-015-current-stage-elapsed.md) — `scan_runs.current_stage_started_at` + API `current_stage_elapsed_seconds`,补上正在跑的引擎(如卡很久的 ai_sonnet)的实时计时器(per-engine 耗时只在跑完才落库)
- [FEAT-016 扫描任务触发来源记录](FEAT-016-scan-run-trigger-meta.md) — `scan_runs` 加 `trigger_type/actor/ref/mr_iid/triggered_at` 5 列;`open_or_resume_run(event=)` 开新行落库、resume 不覆盖;手动 vs 自动靠 `ChangeEvent.manual` 显式标记而非 `actor=='admin'`;供控制台区分自动/手动扫描并展示触发人+分支+MR
- [FEAT-017 AI Hunt Category 可编辑(阶段A)](FEAT-017-editable-ai-hunt-categories.md) — AI 扫描 category 从代码常量搬进 `ai_hunt_categories` 表:启动幂等 seed 22 类、空表回落代码常量(零回归)、`/admin/ai/categories` CRUD、引擎每扫描读 DB + 写时 `_invalidate_scanner` 热加载;含 prompt/启停/自定义类别/参考规则映射
- [FEAT-018 知识摄取分类落库 + CRUD(阶段C)](FEAT-018-knowledge-classification-crud.md) — `service_knowledge_docs` 加 `classification`(过去算出即丢)+ `human_edited`;非 ai_context 文档也入库供查看、仅 ai_context 喂 AI(行为不变);`/admin/services/{name}/knowledge` + `/admin/knowledge/{id}` CRUD,人工编辑防再摄取覆盖
- [FEAT-019 逐引擎明细「发现」列区分原始/去重](FEAT-019-scan-run-engine-distinct-findings.md) — 明细「发现」并列展示引擎原始产出(去重前 `findings_count`)+ 去重后 distinct(复用 FEAT-013 `finding_scan_runs` 观测表按 engine 聚合),消除「ai_sonnet 发现 15 却只 1 条」的口径困惑;工具引擎类名→短名映射从引擎注册表派生(tripwire 兜底),伪引擎 distinct=None;纯读无迁移
- [FEAT-020 AI 规则库 + skills 只读浏览(阶段B1)](FEAT-020-ai-rules-skills-browse.md) — 把 AI 参考规则语料(master_rules 2038 + ASVS 345)+ 方法论 skills(159)经 `/admin/ai/rules`、`/admin/ai/skills` 只读暴露(列表+详情+搜索/过滤+分页),澄清「规则才 22 条」实为 category 数、规则库另有 ~2383;纯读无迁移,自定义规则增删为 B2
- [FEAT-021 AI 自定义规则(阶段B2)](FEAT-021-ai-custom-rules.md) — `ai_custom_rules` 表 + `/admin/ai/custom-rules` CRUD;`iter_rules()` 同步 vs DB 异步用「内存快照 + DbRuleSource」桥接,并进同一 registry:自定义规则即入 `/ai/rules?source=custom` 且按 CWE/OWASP/ASVS 被 category 注入;写后刷快照 + 清缓存 + invalidate 热加载
- [FEAT-022 项目理解可编辑(阶段D)](FEAT-022-editable-project-understanding.md) — 接口业务画像可 `PUT /admin/interfaces/{id}` 改并 `human_locked` 锁定(风险分级跳过不覆盖)+ 新 `service_profiles` 表(服务级人工业务描述,折入 `build_ai_context`)+ `GET /admin/services/{name}/ai-context` 预览"AI 看到什么";每扫描读 DB 热加载
- [FEAT-023 选择性 verify + 修 CLI token 漏报](FEAT-023-selective-verify-and-cli-token-fix.md) — `AI_ENGINE_VERIFY_SEVERITIES`(默认全量、可经 /admin/config 窄化到 CRITICAL,HIGH 省 ~2-3x AI 时,低危保留不 verify)+ 修 `claude_cli` input token:原只读 `input_tokens`(未缓存的个位数)漏报~1000x,改为 `input+cache_creation+cache_read` 求和
- [FEAT-024 多项目支持 M1](FEAT-024-multi-project-m1.md) — 新 `projects`/`services` 表 + `/admin/projects` `/admin/projects/{key}/services` CRUD;启动把 YAML manifest 一次性导入 DB 到 `default`、运行时 manifest 从 DB 组装(webhook/scan 零改动)、写后 `reload_manifest` 热重建;"加项目不删旧"落地。数据隔离(project 列)= M2、每项目配置覆盖 = M3
- [FEAT-025 多项目支持 M2 数据隔离](FEAT-025-multi-project-m2-isolation.md) — `project` 落 10 张 service 域表(+回填 default)+ 4 uq 并入 project + `findings.dedup_key` 并入 project(存量加 `default|` 前缀);写读链路全程透传、**跨服务 Feign 解析限同项目**、`corroborate`/`build_ai_context`/风险分级按项目过滤;`/admin/findings?project=` 过滤。两项目同名服务不再串数据(ADR-0019)
- [FEAT-026 废除 default 项目](FEAT-026-abolish-default-project.md) — 「每个 manifest 组 = 一个项目(key=组名)」取代 catch-all `default`;存量数据一次性按组名迁移(`default`→`aigs-middleground`,含 dedup_key 前缀改写),删 default 项目行;空库/新装无 default。修订 ADR-0019
- [FEAT-027 每项目扫描配置覆盖](FEAT-027-per-project-scan-config.md) — 多项目 M3:新 `project_config` 表 + `verify`/`verify 严重度`/`AI 并发` 三键项目可覆盖(AI 引擎扫描时按目标项目解析,默认全局),`/projects/{key}/config` CRUD;category/规则/skills/模型保持全局;附带修正 `ServiceSummary.project` 可空。落地 ADR-0019 §4
- [FEAT-028 扫描引擎目录端点](FEAT-028-engine-catalog-endpoint.md) — 只读 `GET /engines`(声明式目录 + live 健康探测,新引擎自动出现,tripwire 防漏);正面修复 `engine_name` 双轨(6 个子进程引擎补 `engine_name` 类属性,findings/成本/目录三处统一)。落地 DISC-004
- [FEAT-029 系统画像](FEAT-029-system-profile.md) — 系统级画像层:新表 `service_system_profiles` 聚合框架/技术流程/暴露面/风险四维(暴露面引用接口 id、风险引用 finding id,不双轨);新包 `services/profiling/`(确定性框架检测 + DB 聚合 + 一次 AI 合成叙述,失败降级);扫描末尾 `system_profile` 阶段自动生成 + `POST .../regenerate` 免源码重生成;3 个 admin 端点。
- [FEAT-030 按 GitLab 组地址一键导入项目](FEAT-030-group-import.md) — 填一个组地址即自动发现全部仓库并注册为 service + 建 webhook:三端点 `discover-group`(只读预览)/`import-group`(确认落库,冲突跳过不整批失败)/`sync-group`(重同步拉新仓库);新 `GitLabGroupClient` + `SCANNER_PUBLIC_URL` 配置;确定性 API 编排不涉 AI,`repo_url` 存 `http_url_to_repo` 与 parser 对齐。
- [FEAT-031 跨服务调用拓扑](FEAT-031-cross-service-topology.md) — 补齐画像「架构流程 · 跨服务调用」恒空的功能缺口(`service_outbound_calls`/`cross_service_links` 早有表却从无 writer):新 `OutboundCallExtractor`(Feign 调用点 + RestTemplate/WebClient 裸 HTTP,URL 解析 host/path/verb/resolution)+ `upsert_outbound_calls`;新 `cross_link.compute_cross_links` 按 host→service + 模板路径匹配算边,project 全量幂等重算(两端都扫过即点亮,与先后无关);接线为 `cross_service_links` 扫描阶段(软失败),无 schema 变更。
- [FEAT-032 静态引擎扩充 Bandit/Retire.js/Gitleaks](FEAT-032-static-engines-bandit-retire-gitleaks.md) — 对照 strix Kali 工具集([DISC-005](DISC-005-strix-kali-dast-integration.md))补齐三处静态覆盖缺口:bandit(Python SAST,pip)、retire.js(JS 依赖漏洞,npm,强制 `--outputpath` 避开 stdout→stderr 坑)、gitleaks(密钥,`--exit-code 0` 区分命中/错误,发 CWE-798 与 trufflehog 互证);均遵 `_base.py`(有界/不 raise/`engine_name` 唯一),接线 scan+catalog+config_store+admin 短名映射,同步 pyproject/install-tools/Dockerfile/env;+33 测试,全量 1165 passed。
- [FEAT-033 DAST 靶子与授权地基](FEAT-033-dast-target-scope.md) — 线二 DAST 前置([DISC-005](DISC-005-strix-kali-dast-integration.md)):`services.dast_target_url` 专用靶子字段(不复用 internal_url 避双轨)+ 迁移 `f2a9c6d4e7b1`;每项目授权 `DAST_ENABLED`(默认关)+ `DAST_SCOPE_ALLOWLIST`(fail-closed,加入 FEAT-027 PER_PROJECT_KEYS);唯一入口 `dast.scope.resolve_dast_target` 三闸(项目启用∧有靶子∧host命中)+ 拒绝带可区分 reason(FIX-007);host 匹配精确+`*.suffix`。+15 测试,全量 1180 passed。
- [FEAT-034 DAST 引擎 Nuclei](FEAT-034-dast-nuclei-engine.md) — 线二首个主动扫描引擎:`dast/nuclei.py` 经授权闸后 `scan(target_url)` → `nuclei -jsonl` → FindingInput(severity 映射、cwe/cve 供互证、URL 进 message 不污染 file_path)。**决策变更**:nuclei 是单 Go 二进制,直装(install-tools.sh)当子进程跑,**不走 docker.sock/Kali 镜像**(省 root 等价风险),docker.sock 推迟到 ZAP/sqlmap;复用 `_base` runner(有界/不 raise)。+10 测试,全量 1190 passed。out-of-band 触发+持久化待下轮。
- [FEAT-035 DAST 触发轨道 + 持久化](FEAT-035-dast-trigger-track.md) — 补上 DAST 自动调用者与落库:独立 `dast_runs` 表(不复用 scan_runs——DAST 靶子驱动无 sha/SAST 阶段,避免撑坏 FIX-010 进度派生)+ 迁移 `a3b8e2c1d5f9`;`run_dast_scan` 唯一编排(授权闸→引擎→`upsert_finding(scan_run_id=None)` 去重落库不污染 finding_scan_runs→单出口收敛 FIX-006;拒绝落 skipped 行带 reason FIX-007);nuclei matched-at 改进 file_path 让不同 URL 命中 distinct;admin `POST /services/{name}/dast-scan`(background task)+ `GET /services/{name}/dast-runs`。+13 测试,全量 1202 passed。ZAP/sqlmap(docker.sock)与前端面板待后续。
- [FEAT-036 容器化 DAST:ZAP](FEAT-036-dast-zap-containerized.md) — 重型 DAST 走 docker.sock sibling 容器:`dast/docker.py` 运行基建(命名容器 + 共享命名卷交换报告 + 超时 `docker rm -f` 孤儿清理)+ `ZapEngine`(官方 zaproxy 镜像 baseline/full → JSON alerts → FindingInput,每 instance 一条保 distinct,riskcode→severity/cweid→CWE)。**决策**:先 ZAP 铺轨道(sqlmap 后续同轨道)、用官方镜像不自建 Kali(配置化 `ZAP_IMAGE`)。compose 挂 sock+`dast-work` 卷+`group_add DOCKER_GID`,镜像装 `docker-ce-cli`(仅客户端;docker.sock=宿主 root 等价,默认 DAST 关)。+15 测试,全量 1221 passed。
- [FEAT-037 DAST 引擎 sqlmap](FEAT-037-dast-sqlmap-engine.md) — SQL 注入引擎:**pip 直装**(纯 Python,非 docker——sqlmap 无干净官方镜像,同 nuclei 简化);`sqlmap -u --batch --crawl --level --risk --results-file` → 解析 CSV 每行一个确认注入点 → FindingInput(CWE-89 CRITICAL,url→file_path)。接入 DAST roster,配置项进 config_store。附前端对接契约 [docs/api/dast-console-api.md](../../docs/api/dast-console-api.md)(本仓库无前端)。+9 测试,全量 1229 passed。


## FIX — Bug 修复

- [FIX-001 admin 手动触发无法拉源码](FIX-001-admin-trigger-project-id.md) — project_id 写死 0 + manual 假 sha → 触发时经 GitLab API 解析真实 project_id/HEAD sha,无 token 降级缓存复用
- [FIX-002 互证身份字段失效](FIX-002-cwe-normalize-spotbugs-path.md) — CWE 补零归一化到 upsert 唯一入口 + spotbugs 包路径解析为仓库相对;实测 aam-parent cross_type=0 主因是真无共址,修复为预防性
- [FIX-003 Alembic 未接管部署](FIX-003-alembic-deploy-bootstrap.md) — 镜像补 alembic.ini + psycopg2 + entrypoint 幂等 bootstrap(既有库 stamp / 新库 upgrade),迁移终于在生产生效
- [FIX-004 CodeQL --ram 旋钮 + P2 误诊修正](FIX-004-codeql-ram-knob.md) — 活体验证推翻"heap 导致失败":堆警告非致命、rc=2 真因是 call-graph.ql 与 codeql 2.25.6 不兼容(memory 主力故无害);加 default-off 的 CODEQL_RAM_MB 旋钮
- [FIX-005 scan_runs/ai_plan_runs 补进迁移史](FIX-005-backfill-scan-runs-migration.md) — 两张 create_all-only 表从未进 Alembic → 空库 upgrade 建不出、后续 FK 迁移在 PG 上失败;插到 d4a9 前做幂等回填,加 tripwire 断言 upgrade head 表集==模型表集
- [FIX-006 扫描失败后 scan_runs 卡 running](FIX-006-scan-run-not-closed-on-failure.md) — 状态行只在成功路径收敛,异常出口漏 close_run → 失败卡 running 直到 30min sweeper;异常即置 failed 并保留 current_stage,加回归 tripwire
- [FIX-007 分级逻辑变更后旧分级不失效](FIX-007-risk-classify-stale-on-logic-change.md) — 风险分级 resume 键 `prompt_version="v1"` 与逻辑解耦 → 预过滤修复到不了旧数据(webErrorCodes 误标);改用 `CLASSIFY_VERSION`=提示词+预过滤正则指纹,逻辑一改旧分级自动失效重判
- [FIX-008 AI 复核静默漏判 + 默认开启](FIX-008-review-silent-gap-and-enable.md) — 复核 LLM 失败时静默 continue 不留标记(#15 漏判)→ 改写 `needs_review` 标记(可区分/仍 open/下次重判);`AI_FINDING_REVIEW_ENABLED` 默认 True
- [FIX-009 启动对账 + 断点自动续跑](FIX-009-startup-resume-interrupted.md) — 进程崩溃/重启是状态机第四条出口:在途扫描被杀后留 `running` 30min;启动即把孤儿 `running` 收敛为 `interrupted` 并按断点自动续跑(`SCAN_RESUME_ON_STARTUP`)
- [FIX-010 状态与阶段进度自相矛盾](FIX-010-status-progress-contradiction.md) — timed_out/failed 却每阶段 ✓:进度只持久化 2 阶段+前端按状态猜、终态行仍被 mark_* 污染;API 加权威 `stages` 逐阶段状态(前端照渲染)+ `mark_phase_done`/`mark_engine_done` 终态守卫(BUG-004)
- [FIX-011 AI 裁决/归属两段式写入被续跑跳过](FIX-011-ai-checkpoint-verdict-stranding.md) — ~84 条 AI finding 无 scan 裁决/interface/run_id:checkpoint 只写 finding 行、裁决留给后一步 RealScanner,run 在两步间挂掉→续跑跳过→永久缺;裁决/归属/run_id 收敛进 checkpoint 同一事务,`ScanResult.persisted` 防双写(BUG-003 复发)
- [FIX-012 接口详情对有 findings 的接口 500 + 读模型暴露 human_locked](FIX-012-get-interface-findingitem-missing-field.md) — get_interface 构造关联 FindingItem 漏传必填 `last_seen_scan_run_id`(有 findings 才炸,happy path 掩盖);同时 InterfaceItem 加性暴露 human_locked 供控制台锁定 UI(BUG-005)
- [FIX-013 DAST 子系统上线前对抗式审查修复](FIX-013-dast-review-hardening.md) — DAST(FEAT-033~037)上真 docker.sock 前对抗审查修 5 条"过 stub 挂真环境"的 bug:sqlmap crawl=0 静默丢注入(夹到≥1)、ZAP 超时泄漏报告(单 try/finally)、共享卷名受 COMPOSE_PROJECT_NAME 前缀影响致静默丢全部报告(compose 显式 `name:` 固定)、跨容器 UID 卷权限(chmod 0777)、dast_runs 无崩溃/取消恢复(CancelledError 收敛 + 启动对账)+ 逐引擎隔离。+3 tripwire,全量 1232 passed

## OPS — 运维操作

- [OPS-001 修复被两段式写入搁浅的 AI 裁决](OPS-001-repair-stranded-ai-verdicts.md) — 部署 FIX-011 后,按 `raw_output` 精确定位并删除搁浅 finding 的 `ai_plan_runs`(35 条而非全量 288),同 sha 重扫由新 checkpoint 原子补齐裁决/归属/run_id
- [OPS-002 iam/middleground 组导入联调 + webhook 403 诊断](OPS-002-iam-middleground-group-import-webhook-403.md) — FEAT-030 首次真实联调:部署 + discover/import 18 服务成功、`SCANNER_PUBLIC_URL` 配置;webhook 全 403,根因=token 账号 `yangye` 对该组仅 Reporter(20),建 hook 需 Maintainer(40)+,与 scope 无关;附补权限后重跑步骤

## DISC — 调研讨论

- [DISC-001 引入 codebase-memory 作 AI 调用链来源](DISC-001-codebase-memory-call-graph.md) — 选项 C:Java 用图谱作主调用链;实测固化"无 Java 污点、不替代 CodeQL 安全套件"
- [DISC-002 AI 复核 pass 过滤工具误报](DISC-002-ai-finding-review-pass.md) — 只复核 SAST 代码类,用调用链可达性 + 反驳式提示词出 post_process 裁决;FP 按置信度分档(高置信关闭/中低降权),CVE 不复核
- [DISC-003 优化增强空间评估](DISC-003-optimization-assessment.md) — P0:互证因 CWE 格式不一致+缺失近乎失效;P1:GitLab token / 裁决未暴露控制台;P2:CodeQL heap / verifier 双轨存储
- [DISC-004 扫描引擎控制台化](DISC-004-scan-engines-console.md) — 引擎纳入控制台方案:新增只读 `GET /engines` 目录(数据驱动,新引擎自动出现)+ 按引擎归类现有 `/config` + 复用 `scan_engine_runs` 成本;引擎保持全局;含新增引擎后端 checklist。暂不实现
- [DISC-005 引入 strix Kali 军火库补齐 DAST](DISC-005-strix-kali-dast-integration.md) — strix 传统工具无引擎化(只在 Kali 镜像里靠 agent shell 自主调),SAST 部分与本平台重叠、DAST 是真短板;决策两线:线一自封装静态引擎(bandit/gitleaks/retire.js)先做、线二借 strix 镜像自写有界 DAST 引擎(nuclei/ZAP,输入 target_url)带外跑;strix 自主 agent 暂不做(留作成熟后 P0/P1 深度验证可选层);三前置:接口→靶子URL映射、docker.sock、每靶子 scope allowlist

## REFACTOR — 重构优化

- [REFACTOR-001 verifier 结果统一到 finding_verdicts](REFACTOR-001-verifier-verdict-unification.md) — 消除 raw_output['verifier'] 与 finding_verdicts 双轨:scan 裁决改写表(单一数据源),verifier-stats 改查表,加性回填迁移
- [REFACTOR-002 finding-runs 批次口径对齐扫描历史](REFACTOR-002-finding-runs-align-scan-history.md) — 批次 pill 由「仅列产出过的 run」改为「有产出 ∪ 已完成」LEFT JOIN:completed 零产出显示 0、failed 有产出(如失败前已写库)保留、aborted/失败零产出排除,和=引擎总数且编号与扫描历史一致;筛选下沉 ON 防退化 INNER,前端 limit 3→20 + 非累计说明
