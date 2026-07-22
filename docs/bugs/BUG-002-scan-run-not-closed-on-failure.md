# 长任务状态机只在成功路径收敛,异常/失败出口留下"running"孤儿

- **编号:** BUG-002
- **首次发现:** 2026-07-06
- **严重度:** 中
- **关联修复:** [FIX-006](../changelog/FIX-006-scan-run-not-closed-on-failure.md) · **沉淀规则:** CLAUDE.md《异步优先(Python async)》第 4 条

> 单次修复的完整叙述见 [FIX-006](../changelog/FIX-006-scan-run-not-closed-on-failure.md),这里只沉淀根因模式 → 防线 → 规则。

## 现象

扫描致命失败(source 404 等)后,`scan_runs` 行仍 `status=running`,控制台一直显示"⟳ 当前阶段",要等 30 分钟心跳 sweeper 才翻 `timed_out`,读起来像卡死。

## 根因(架构级)

**持久状态行只在 happy path 收敛到终态。** `RealScanner.__call__` 仅在成功结尾 `close_run(completed)`;
异常出口(`_scan_body` 抛错)只在 `finally` 里清理副资源(心跳 beater),没把主状态行落到终态。于是失败
= 停在 `running` + 最后阶段,靠"下次触发 abort"或"心跳 sweeper 超时"这类**外部兜底**兜,而非任务自身
在出口收敛。属自检表的"只让当前复现场景/成功路径通过":状态机缺"失败也是一种终态"的显式转移。

同类风险点:任何"入口置 in-progress、结尾置 done"的持久状态(scan_runs、未来的 task/job 表),只要
中途 return/raise/cancel 有任一条没显式收敛,就会留孤儿。

## 复发防线(Tripwire)

- **测试**:`backend/app/tests/services/test_scan.py::test_scan_failure_marks_run_failed_not_left_running`
  —— 用 `_FailingSource` 让扫描中途抛错,断言 `scan_runs` 行收敛为 `status='failed'`(且 `current_stage`
  保留),而非停在 `running`。
  ```bash
  cd backend && pytest app/tests/services/test_scan.py -k failure_marks_run_failed
  ```
- **入口不变量**:凡"入口置 in-progress"的持久状态行,其驱动函数必须在成功/异常/取消三条出口都显式收敛
  (取消可按业务保留给上游兜底,但需在代码注释里写明理由)。

## 关联规则

- CLAUDE.md《异步优先(Python async)》第 4 条 —— 「长任务持久状态必须在所有出口收敛」。

## 复发记录

| 日期 | 又发生在哪 | 防线为何没拦住 | 加强措施 |
|------|-----------|----------------|----------|
| 2026-07-07 | scanner 容器重启,杀死在途 aam-parent 扫描,行留 `running` 直到 30min sweeper(FIX-009) | FIX-006 只覆盖**进程内异常出口**(except→close_run);进程被 kill 时没有任何 except/finally 能跑,是状态机的**第四条出口(进程死亡)**,原防线管不到,只剩 30min sweeper 兜底 | 启动对账 `reconcile_interrupted_runs`:新进程一启动即把残留 `running` 判为孤儿→`interrupted`(消灭 30min 盲区),并按断点自动续跑。tripwire:`test_reconcile_marks_running_as_interrupted` + `test_resume_interrupted_dispatches_resumable_only`;规则 CLAUDE.md《异步优先》第 4 条补"第四条出口=进程崩溃/重启,启动时对账" |
