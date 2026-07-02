# 创建项目 SOP 文档

- **编号:** FEAT-001
- **日期:** 2026-06-30
- **状态:** 已完成
- **类型:** 新功能(文档)

## 需求背景

8 阶段流水线(webhook 自动扫描 + 手工 audit-* 审计)的契约、产物、失败模式散在代码注释、ADR、agent description 里。出事时需要 10-30 分钟才能从代码反推出"phase N 在干嘛、产物落哪、为什么挂"。
新开 Claude 会话或新人接手时也没有一份"先读这一份就懂全流程"的入口。

## 讨论过程

讨论了 4 种"可复用"形态:

1. **SOP 文档** — 给人看,无自动化,最便携 ✅
2. Claude Code skill — 给 AI 跑,但 webhook 已经是 source of truth,再做 skill 等于重写
3. CLI / Docker 入口 — 给任何人 / CI 跑,代价最大
4. SOP + skill 同时做 — 需要持续同步,维护成本高

选 1,理由:
- auto-scan 已经全自动,跑时不需要 skill 介入,只有 debug 时需要人/AI 看
- audit-* 已经有 `/audit-*` slash 命令(本身就是迷你 skill),不需要再包一层
- SOP 单纯做"事后排查 + onboarding"的索引,投入最小、价值最直接

补充决定:auto-scan 与 audit-* **两条都写**,但都放本项目 `docs/sop/`,
audit-* SOP 顶部明确标注"这是外部工具,粘到这里是为了一处查阅"。

## 技术实现

新增文件:

- `docs/sop/README.md` — SOP 目录索引 + 维护规则
- `docs/sop/auto-scan-pipeline.md` — webhook 自动扫描 8 阶段(从 `backend/app/services/scan.py` 反推)
- `docs/sop/audit-pipeline.md` — `/audit-*` 手工审计 8 阶段(从 `~/.claude/commands/audit-*.md` 反推)

每个 phase 固定 6 字段:触发 / 输入 / 产物 / 退出条件 / 常见失败 & 排查 / 手工重跑。

auto-scan 8 阶段映射:

1. Resume Setup → `open_or_resume_run`
2. Source Fetch → `SourceFetcher.fetch_service`
3. Interface Extraction → extractor dispatch + LLM gap-fill + upsert
4. Dependency Analysis → missing SNAPSHOT + GitLab artifact discovery
5. Knowledge Ingest → `KnowledgeIngestor.ingest`(必须 before engines)
6. Risk Classification → `InterfaceRiskClassifier.classify`
7. Scan Engines → Semgrep / Trivy / Trufflehog / DepCheck / CodeQL / SpotBugs / AI Sonnet / AI Opus(opt-in)
8. Corroboration & Close → `corroborate` + `close_run`

audit-* 8 阶段:infra-recon → audit-sast → audit-discover → audit-classify → audit-chain → audit-scan(前) → audit-scan(后) → audit-report。

## 验证方式

1. 读 `docs/sop/auto-scan-pipeline.md`,逐 phase 对照 `backend/app/services/scan.py` 的真实代码,确认每 phase 的"输入 / 产物 / 退出条件"字段与代码一致。
2. 读 `docs/sop/audit-pipeline.md`,对照 `~/.claude/commands/audit-*.md` 的 slash 命令定义,确认参数和输出路径一致。
3. 模拟一次 onboarding:闭着代码只看 SOP,能不能讲出"Phase 5 失败,我先 grep 什么、看哪张表、怎么手工重跑"。能 → 合格。

## 后续

- 2026-06-30:在 [CLAUDE.md](../../CLAUDE.md) 顶部参考行追加 `docs/sop/` 链接,标注"debug / onboarding 先看 docs/sop/",和现有 CONTEXT.md / docs/adr/ / docs/ops/ 并列。
