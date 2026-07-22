# AI finding 裁决/归属「两段式写入」被续跑跳过导致永久缺失

- **编号:** FIX-011
- **日期:** 2026-07-07
- **状态:** 已完成
- **类型:** Bug修复
- **关联 PR / Issue:** BUG-003(同根因复发)、OPS-001(历史数据修复)、REFACTOR-001(裁决统一进 finding_verdicts)

## 需求背景

安全大屏「AI 误报抑制率 0.0%」排查时发现:138 条 AI finding 里约 84 条**没有 scan 层裁决**(`verifier-stats` 里落入 `no_verifier`),且这些 finding 同时缺 `interface_id`、`last_seen_scan_run_id`。对着在跑的 Postgres 实例逐条核实,确认不是 backfill 缺失,而是一条写入链路的结构缺陷。

> 说明:大屏「AI 误报抑制率」显示 0.0% 另有独立成因(前端 KPI 接到了 scan 互证层 `verifier-stats` 而非 post_process 复核层 `finding-review-stats`,scan 层职责是给 AI finding 背书、结构上极少驳回),属前端问题,不在本次后端修复范围。本次修的是**裁决/接口归因/最近N次过滤的数据完整性**。

## 讨论过程

AI finding 有两条写库路径:

1. **断点 checkpoint**(`engine.py` `checkpoint_plan`):每个 plan 完成即 `upsert_finding(sha=...)` + `record_ai_plan_attempt(outcome="completed")`,同事务提交。为断点续跑(task #174)。**但只写 finding 行**,不写 `scan_run_id`、不写 `scan_verdict`、不写 interface 归属。
2. **RealScanner._run_engine**(`scan.py`):引擎整体跑完后对 `result.findings` 再 upsert(带 `scan_run_id`)+ `add_verdict(layer="scan")` + 设 `interface_id` + `link_finding_to_interface`。

`scan_verdict / interface_id / last_seen_scan_run_id` **只在路径 2 写**。一旦某次 run 在路径 1 之后、路径 2 之前挂掉(实测 run 34 `timed_out` 在 `engine:ai_sonnet`),它 checkpoint 落的 finding 永久停在无裁决状态;续跑(run 38)靠 `ai_plan_runs.outcome='completed'` 跳过这些 plan,它们再也进不了路径 2 → 裁决永远不写。`ai_plan_runs` 的 "completed" 只保证路径 1 做了、不保证路径 2 做了 —— **BUG-003(续跑跳过产生静默覆盖缺口)同根因复发**。

选定方案 A:把「finding + scan 裁决 + interface 归属 + run_id」收敛进 checkpoint 的**同一原子事务**,让 "plan completed" ⟺ "裁决/归属已落库"。为避免与路径 2 双写,给 `ScanResult` 加 `persisted` 标记,`_run_engine` 见 `persisted=True` 即跳过自身重写。

否决的方案 B(续跑时对账补写路径 2):保留双轨、治标,违背「单一写入口」。

## 技术实现

- **`app/services/engines/_base.py`**:`ScanResult` 新增 `persisted: bool = False`。
- **`app/services/scan.py`**:
  - `ScanEngine` Protocol 的 `scan(...)` 加 `run_id: int | None = None`。
  - `_run_engine` 调用 `engine.scan(..., run_id=run_id)`;在 `if not result.findings` 守卫后加 `if result.persisted: return result`(跳过重复持久化,计数仍由调用方按 `len(result.findings)` 记录 → `scan_engine_runs` 不受影响)。
- **`app/services/engines/ai/engine.py`**:
  - `AIEngine.scan` 加 `run_id`。
  - `checkpoint_plan` 的 per-finding 循环内,在既有事务里补:`upsert_finding(scan_run_id=run_id)`、`add_verdict(layer="scan")`(当 `f.scan_verdict` 存在)、设 `row.interface_id` + `link_finding_to_interface(via="direct_handler")`(当 `f.interface_id` 存在)。与 `record_ai_plan_attempt` 同一 `commit`。
  - 主返回 `persisted=(sha is not None)`(sha 为 None 的 legacy/测试路径不 checkpoint,仍走路径 2)。
- 复用 `findings/writer.py` 现成的 `add_verdict` / `link_finding_to_interface`(幂等/收敛)。

## 验证方式

```bash
cd backend && pytest app/tests/services/engines/test_ai_engine.py app/tests/services/test_scan.py
# 全量:993 passed
```

- 新增 tripwire `test_ai_engine.py::test_checkpoint_persists_verdict_attribution_and_run_id`:带 sha+run_id 扫一条 finding(verifier 未驳回),断言 DB 中该 finding `last_seen_scan_run_id`、`interface_id` 均落库,且有且仅有一条 `finding_verdicts(layer="scan", is_current)`、一条 `finding_interface_links(via="direct_handler")`。
- 新增 `test_scan.py::test_persisted_engine_skips_realscanner_repersist`:`persisted=True` 时 `_run_engine` 不重写(0 FindingRow),但 `scan_engine_runs.findings_count` 仍等于 `len(result.findings)`。
- 历史数据修复见 [OPS-001](OPS-001-repair-stranded-ai-verdicts.md)。
