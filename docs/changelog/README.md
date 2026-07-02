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

## FIX — Bug 修复

- [FIX-001 admin 手动触发无法拉源码](FIX-001-admin-trigger-project-id.md) — project_id 写死 0 + manual 假 sha → 触发时经 GitLab API 解析真实 project_id/HEAD sha,无 token 降级缓存复用
- [FIX-002 互证身份字段失效](FIX-002-cwe-normalize-spotbugs-path.md) — CWE 补零归一化到 upsert 唯一入口 + spotbugs 包路径解析为仓库相对;实测 aam-parent cross_type=0 主因是真无共址,修复为预防性
- [FIX-003 Alembic 未接管部署](FIX-003-alembic-deploy-bootstrap.md) — 镜像补 alembic.ini + psycopg2 + entrypoint 幂等 bootstrap(既有库 stamp / 新库 upgrade),迁移终于在生产生效
- [FIX-004 CodeQL --ram 旋钮 + P2 误诊修正](FIX-004-codeql-ram-knob.md) — 活体验证推翻"heap 导致失败":堆警告非致命、rc=2 真因是 call-graph.ql 与 codeql 2.25.6 不兼容(memory 主力故无害);加 default-off 的 CODEQL_RAM_MB 旋钮

## OPS — 运维操作

_(无)_

## DISC — 调研讨论

- [DISC-001 引入 codebase-memory 作 AI 调用链来源](DISC-001-codebase-memory-call-graph.md) — 选项 C:Java 用图谱作主调用链;实测固化"无 Java 污点、不替代 CodeQL 安全套件"
- [DISC-002 AI 复核 pass 过滤工具误报](DISC-002-ai-finding-review-pass.md) — 只复核 SAST 代码类,用调用链可达性 + 反驳式提示词出 post_process 裁决;FP 按置信度分档(高置信关闭/中低降权),CVE 不复核
- [DISC-003 优化增强空间评估](DISC-003-optimization-assessment.md) — P0:互证因 CWE 格式不一致+缺失近乎失效;P1:GitLab token / 裁决未暴露控制台;P2:CodeQL heap / verifier 双轨存储

## REFACTOR — 重构优化

- [REFACTOR-001 verifier 结果统一到 finding_verdicts](REFACTOR-001-verifier-verdict-unification.md) — 消除 raw_output['verifier'] 与 finding_verdicts 双轨:scan 裁决改写表(单一数据源),verifier-stats 改查表,加性回填迁移
