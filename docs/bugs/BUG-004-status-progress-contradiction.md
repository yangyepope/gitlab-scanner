# 状态字段与派生进度视图自相矛盾(终态却显示全部完成)

- **编号:** BUG-004
- **首次发现:** 2026-07-07
- **严重度:** 中(误导运维,不误数据;但把"卡死/失败"读成"全绿"会漏掉真问题)
- **关联修复:** [FIX-010](../changelog/FIX-010-status-progress-contradiction.md) · **沉淀规则:** CLAUDE.md《异步优先(Python async)》第 5 条

> **这份文档存在的唯一目的:让同类 bug 不再发生。**

## 现象

`scan_runs` 行状态 `timed_out`(或 `failed`),但控制台「扫描过程」清单每一步都 ✓(含实际从未跑到的 跨引擎互证 / AI 复核)。详见 [FIX-010](../changelog/FIX-010-status-progress-contradiction.md)。

## 根因(架构级)

同一事实有**两个不对账的表示**,任一处漏更就矛盾:

1. **派生视图靠下游猜,而非后端单一权威推导**。后端只把 10 个阶段里的 2 个持久化进 `phases_completed`,其余只存在于瞬时 `current_stage`。前端拿不到完整逐阶段真相,只能按 `status` 猜——终态就整张打 ✓。这是"前端各自兜底"这一类补丁式缺陷:业务语义没有在后端一处收敛成权威结构,下游各自臆测必然发散。
2. **终态行仍可被进度写入变异**。`mark_phase_done`/`mark_engine_done` 缺 `status != "running"` 守卫(而 `set_current_stage` 有),被 sweeper 提前 reap 的活体扫描继续补 phase → 终态行还在长绿。终态本应是**冻结**的,任何"入口置 running、出口置终态"的状态机,其中间进度写都必须在终态后失效。

诱因链:并发扫描把 DB 连接池占满 → 心跳饿死 → sweeper 30min 误判活体为 timed_out(诱因已由 [FEAT-014](../changelog/FEAT-014-max-concurrent-scans.md) `MAX_CONCURRENT_SCANS=1` 收敛)。但即便不再误 reap,展示层的两处不对账仍须各自堵死。

## 复发防线(Tripwire)

- **测试**:`backend/app/tests/api/test_admin.py::test_stage_statuses_timed_out_at_engine_no_phantom_checks` —— timed_out@`engine:ai_sonnet` 时 engine_scan=failed、corroboration/finding_review=pending,断言下游阶段不再被打 ✓(先红后绿)。
- **测试**:`backend/app/tests/api/test_admin.py::test_stage_statuses_completed_all_done` / `_running_marks_current` / `_failed_unknown_stage_all_pending` —— 锁定权威推导的四条分支。
- **测试**:`backend/app/tests/services/test_scan_heartbeat.py::test_mark_phase_done_noop_on_swept_row` —— 行被 sweep 成 timed_out 后 `mark_phase_done`/`mark_engine_done` 不再改 `phases_completed`/`engines_completed`。

## 关联规则

- CLAUDE.md《异步优先(Python async)》第 5 条 —— 「终态行不可再被进度写入污染;进度展示由后端单一权威推导」。与第 4 条(FIX-006,状态在所有出口收敛)、[BUG-002](BUG-002-scan-run-not-closed-on-failure.md) 同属 `scan_runs` 状态机的完整性:出口要收敛(#4)、终态要冻结且派生视图要对账(#5)。

## 复发记录

| 日期 | 又发生在哪 | 防线为何没拦住 | 加强措施 |
|------|-----------|----------------|----------|
| —    | 暂无      | —              | —        |
