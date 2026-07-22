# 成本指标(AI token 用量 + 每引擎耗时)

- **编号:** FEAT-009
- **日期:** 2026-07-03
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** 与 FEAT-008 同批交付

## 需求背景

平台需展示扫描成本:AI token 用量此前只经 `_log_usage()` 打日志、从不入库;各引擎耗时完全
没记录。本功能把每次扫描 **每引擎的 token 用量 + wall-clock 耗时** 落库,并新增聚合接口给
控制台展示。

## 讨论过程

存储粒度选 **每 (scan_run × engine) 一行的新表 `scan_engine_runs`**(而非在 `scan_runs`
加 JSON 列):关系型更干净,既放耗时也放 per-engine token 小计,聚合接口直接 `group_by(engine_name)`。

Token 捕获链路:`CompletionResult` 本就有 token 字段,`anthropic_http` / `openai_compat`
已填,唯 `claude_cli` 丢弃(本次修复)。各调用方原先只读 `.text`/`.failed`,token 被丢——
本次让 AIEngine / verifier / finding-review / risk-classify 把 token 汇总回传到各自的
返回体,再由 RealScanner 写行。gapfill / knowledge 两个小/默认关的 LLM 调用本期仍仅日志、
不单独入库(量小,后续可扩)。

## 技术实现

- **表 `scan_engine_runs`**(`db/models.py` `ScanEngineRunRow`):scan_run_id FK / engine_name /
  elapsed_seconds / findings_count / input_tokens / output_tokens / model / status / finished_at,
  unique(scan_run_id, engine_name)。迁移同 FEAT-008(`d4a9c2f1e7b8`)。
- **`ai/client.py`**:`ClaudeCliAIClient.complete` 从 `--output-format json` 的 `usage` 提取
  input/output tokens + model(此前丢弃)。
- **`engines/_base.py`**:`ScanResult` 增 `input_tokens/output_tokens/model`。
- **`ai/engine.py`**:`_accumulate_usage` + per-scan 累加器,汇总主 hunt 调用 + verifier 调用的
  token 到 `ScanResult`。
- **`ai/verifier.py`** `VerificationResult`、**`findings/review.py`** `ReviewReport`、
  **`risk/classify.py`** `RiskReport` / **`risk/classifier.py`** `RiskClassification` 均加 token 字段。
- **`scan_resume.py`** `record_engine_run`(upsert 一行);**`scan.py`** 引擎循环 + risk + review 各
  计时并写 `scan_engine_runs`(`engine_name` 含 `ai_sonnet`/`ai_opus`/`semgrep`…/`finding_review`/
  `risk_classify`)。`resume` 为 None(DB 故障降级)时跳过写行。
- **`engines/ai/engine.py`**:`AIEngine` 暴露**公有** `engine_name`(此前只有私有 `self._engine_name`)。
  RealScanner 引擎循环 / resume 去重 / 本功能的 cost 行都按 `getattr(engine, "engine_name", ...)`
  取名,缺公有属性时两个 AI pass 会都塌缩成类名 `"AIEngine"` 并在 `scan_engine_runs`
  唯一约束上撞车(opus 覆盖 sonnet)。代码审查发现,已修 + 加回归测试。
- **`engines/_base.py`** `accumulate_usage`:token 累加逻辑收敛到一处,engine/review/risk 共用。
- **`api/routes/admin.py`**:`GET /admin/cost-stats?service=&days=`,按 engine 聚合
  `func.sum(input/output tokens, elapsed)` + count。

## 验证方式

```bash
cd backend && pytest app/tests/services/engines/ai/test_client_cli_usage.py \
  app/tests/services/test_scan.py::test_scan_records_engine_cost_and_timing \
  app/tests/api/test_admin_config_cost.py
```

覆盖:claude_cli token 解析(含缺失回落)、扫描后 `scan_engine_runs` 落库 token/elapsed、
`/admin/cost-stats` 聚合 + service/days 过滤。手动:触发扫描 → 查 `scan_engine_runs` 表 →
`curl GET /api/admin/cost-stats`。

## 增强(2026-07-06):三级下钻(按服务 + 单次扫描明细)

平台侧需要在「全局 + 按引擎」之上再下钻到**单个服务**与**单次扫描(含具体时间)**。

- **`api/routes/admin.py`**:
  - `CostStats` 响应新增 `by_service: list[ServiceCost]`——join `scan_runs` 按 `service_name`
    分组;`runs=count(distinct scan_run_id)`(去重扫描次数,区别于 by_engine 的行数)、
    `last_run_at=max(started_at)`。沿用相同 service/days 过滤。
  - 新增 `GET /admin/cost-runs?service=&days=&limit=`:返回最近 limit 次**有成本记录**的扫描
    (`RunCost`),每条含 `started_at`/service/sha/status + 汇总 + 逐引擎明细 `EngineRunDetail`;
    按 started_at 倒序,**按 run 数分页**(先取前 limit 个 run 再拉其 engine 行,避免逐行截断)。
- **`app/tests/api/test_admin_config_cost.py`**:新增 by_service 汇总、cost-runs 分组/倒序、
  service/limit 过滤断言。

> 无新表 / 无迁移——纯读侧聚合,复用既有 `scan_engine_runs`。历史扫描(早于本功能上线)未采集
> token,无法回填,属既定事实。

验证:`uv run pytest app/tests/api/test_admin_config_cost.py`(12 passed);临时插数据 curl
`/admin/cost-stats`(by_service)与 `/admin/cost-runs` 核对分组/倒序后删除还原。

