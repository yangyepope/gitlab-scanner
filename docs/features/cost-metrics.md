# 成本指标(cost-metrics)

> 位置:扫描后处理(RealScanner 引擎循环 + risk/review 阶段)+ AI client + 观测 API(`/admin/cost-stats`)。
> 关联:[FEAT-009](../changelog/FEAT-009-cost-metrics.md)。

## 需求背景

展示扫描成本:AI token 用量原先只打日志不入库、各引擎耗时未记录。本功能把每次扫描每引擎的
token + wall-clock 耗时落库并提供聚合接口。详见 [FEAT-009](../changelog/FEAT-009-cost-metrics.md)。

## 数据结构 / 数据库设计

| 表 / 模型 | 字段 | 类型 | 说明 |
|-----------|------|------|------|
| `scan_engine_runs`(`ScanEngineRunRow`) | `id` | int PK | |
| | `scan_run_id` | FK→scan_runs.id (CASCADE) | 归属扫描运行 |
| | `engine_name` | str | `ai_sonnet`/`ai_opus`/`semgrep`…/`finding_review`/`risk_classify` |
| | `elapsed_seconds` | float | wall-clock 耗时 |
| | `findings_count` | int | 该引擎产出 finding 数 |
| | `input_tokens` / `output_tokens` | int? | LLM 引擎才有,其余 NULL |
| | `model` | str? | 代表模型 |
| | `status` | str | ok / skipped / error |
| | `finished_at` | datetime | |

unique(scan_run_id, engine_name)。迁移:`backend/app/db/migrations/versions/d4a9c2f1e7b8_*.py`。

## 配置项

无新增 `Settings` 字段。

## 接口列表

| 方法 | 路径 | 参数 | 返回 | 鉴权 |
|------|------|------|------|------|
| GET | `/api/admin/cost-stats` | `service?`、`days?`(1-365) | `{total_input_tokens,total_output_tokens,total_tokens,total_elapsed_seconds,by_engine:[{engine,input_tokens,output_tokens,total_tokens,elapsed_seconds,runs,findings}]}` | X-Admin-Token |

内部契约:`scan_resume.record_engine_run`(upsert 一行);`CompletionResult` /
`VerificationResult` / `ScanResult` / `ReviewReport` / `RiskReport` / `RiskClassification`
均带 `input_tokens/output_tokens/model`。

## 与其他模块 / 扫描引擎的交互

- **token 捕获**:三个 client backend 里 `claude_cli` 原先丢 token,本次从 JSON envelope 的
  `usage` 提取;`anthropic_http`/`openai_compat` 本就填。AIEngine 用 per-scan 累加器汇总主 hunt
  调用 + verifier 调用;finding-review、risk-classify 各自在报告里合计。
- **写行**:`RealScanner` 引擎循环 / risk 阶段 / review 阶段各 `time.monotonic()` 计时,经
  `record_engine_run` 写 `scan_engine_runs`。
- **失败降级**:`resume` 为 None(scan_runs 开行失败的降级路径)→ 跳过写行,不影响扫描;
  引擎抛异常 → status=error;非 LLM 引擎 token 列为 NULL。gapfill/knowledge 两个小 LLM 调用
  本期仅日志、不入库。

## 影响范围

- `backend/app/db/models.py`(`ScanEngineRunRow`)、`backend/app/services/scan_resume.py`(`record_engine_run`)
- `backend/app/services/scan.py`(引擎循环 + risk + review 计时写行,`_run_engine` 返回 ScanResult)
- `backend/app/services/engines/_base.py`(ScanResult token 字段)、`engines/ai/client.py`(claude_cli)、
  `engines/ai/engine.py`、`engines/ai/verifier.py`、`findings/review.py`、`risk/classify.py`、`risk/classifier.py`
- `backend/app/api/routes/admin.py`(`/admin/cost-stats`)
- 迁移:`backend/app/db/migrations/versions/d4a9c2f1e7b8_*.py`
- 测试:`backend/app/tests/services/engines/ai/test_client_cli_usage.py`、
  `backend/app/tests/services/test_scan.py::test_scan_records_engine_cost_and_timing`、
  `backend/app/tests/api/test_admin_config_cost.py`

## 验证方式

```bash
cd backend && pytest app/tests/services/engines/ai/test_client_cli_usage.py \
  app/tests/services/test_scan.py::test_scan_records_engine_cost_and_timing \
  app/tests/api/test_admin_config_cost.py
```

手动:触发扫描 → 查 `scan_engine_runs` 表 → `curl GET /api/admin/cost-stats`。

## 修改记录

| 日期 | 变更 | 关联 changelog |
|------|------|----------------|
| 2026-07-03 | 初版 | [FEAT-009](../changelog/FEAT-009-cost-metrics.md) |
| 2026-07-06 | 三级下钻:`/cost-stats` 增 `by_service`(按服务聚合)、新增 `GET /cost-runs`(单次扫描逐引擎明细,按 started_at 倒序);纯读侧聚合、无新表/迁移 | [FEAT-009](../changelog/FEAT-009-cost-metrics.md) |
