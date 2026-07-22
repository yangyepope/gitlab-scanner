# scan_runs 状态与阶段进度自相矛盾(已超时却每步都 ✓)

- **编号:** FIX-010
- **日期:** 2026-07-07
- **状态:** 已完成
- **类型:** Bug修复
- **关联 PR / Issue:** 关联 [BUG-004](../bugs/BUG-004-status-progress-contradiction.md)、功能 [scan-progress](../features/scan-progress.md);上游诱因见心跳饥饿讨论(并发扫描 → 见 [FEAT-014](FEAT-014-max-concurrent-scans.md))

## 需求背景

控制台上 aam-parent 的 run #34 状态显示「已超时」,但下方「扫描过程」清单**每一个阶段(含引擎扫描 / 跨引擎互证 / AI 复核)都是 ✓**——自相矛盾。而实际上上一刻它还卡在 `engine:ai_sonnet`,根本没跑到互证/复核。失败时也一样(状态 failed,阶段全绿),运维无法从进度判断扫描到底死在哪。

## 根因

两处叠加(详见 [BUG-004](../bugs/BUG-004-status-progress-contradiction.md)):

1. **后端进度只持久化了 2 个阶段**:`current_stage` 会走遍所有阶段,但只有 `knowledge`、`interface_risk_classification` 调 `mark_phase_done` 写进 `phases_completed`(截图里唯一带时间戳的两行)。其余阶段前端无据可依,只能**按状态猜**——终态就把整张清单打 ✓。派生视图(清单)与状态字段各推一套 → 矛盾。
2. **终态行仍被进度写入污染**:`mark_phase_done` / `mark_engine_done` 没有 `set_current_stage` 那样的 `status != "running"` 守卫。心跳饥饿被 sweeper 提前标 `timed_out` 后,仍活着的扫描协程会继续 `mark_*`,给已终态的行补 phase/engine,坐实「timed_out 却全 ✓」。

## 技术实现

正面修复,单一数据源:

- **权威逐阶段状态**:`admin.build_stage_statuses(status, current_stage)` 纯函数,按固定阶段序 + `current_stage`(`engine:*`→`engine_scan`)推导每阶段 `done/running/failed/pending`。`completed`→全 done;`running`→当前 running、之前 done、之后 pending;`timed_out/failed/aborted/interrupted`→卡住那步 `failed`、之前 done、之后 pending;终态但 current_stage 未知→全 pending(不敢声称完成)。`ScanRunDetail` 新增 `stages: list[StageStatus]`,前端**照渲染,不再自己猜**。
- **终态守卫**:`mark_phase_done` / `mark_engine_done` 加 `if row is None or row.status != "running": return`(与 `set_current_stage` 对齐),终态行冻结,不再累积幻影进度。

上游诱因(心跳被并发扫描饿死 → 被误 reap)已由 [FEAT-014](FEAT-014-max-concurrent-scans.md) `MAX_CONCURRENT_SCANS=1` 收敛;本 FIX 处理的是"即便被误标,展示也要自洽"这一层。

## 验证方式

```bash
cd backend && pytest app/tests/api/test_admin.py app/tests/services/test_scan_heartbeat.py
```

tripwire:
- `test_stage_statuses_timed_out_at_engine_no_phantom_checks`:timed_out@`engine:ai_sonnet` → engine_scan=failed、corroboration/finding_review=pending(不再 ✓)。
- `test_stage_statuses_completed_all_done` / `_running_marks_current` / `_failed_unknown_stage_all_pending`。
- `test_mark_phase_done_noop_on_swept_row`:sweep 成 timed_out 后 `mark_phase_done`/`mark_engine_done` 不再改行。

活体:`docker compose build scanner && up -d scanner`,对一条 timed_out 的 run 调 `GET .../scan-runs/{id}`,`stages` 里卡住阶段为 failed、其后 pending。

## 影响范围

- `backend/app/services/scan_resume.py`(`mark_phase_done`/`mark_engine_done` 终态守卫)
- `backend/app/api/routes/admin.py`(`StageStatus` 模型 + `build_stage_statuses` + `ScanRunDetail.stages`)
- 测试:`backend/app/tests/api/test_admin.py`、`backend/app/tests/services/test_scan_heartbeat.py`
- **前端(omniapi)需改**:「扫描过程」清单改为渲染 `stages` 数组,不再按状态自行推断 ✓。
