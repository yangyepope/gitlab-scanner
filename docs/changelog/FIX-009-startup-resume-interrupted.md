# 启动对账 + 断点自动续跑(重启/崩溃不再丢在跑的扫描)

- **编号:** FIX-009
- **日期:** 2026-07-07
- **状态:** 已完成
- **类型:** Bug修复
- **关联:** [BUG-002](../bugs/BUG-002-scan-run-not-closed-on-failure.md)(同类:状态未在所有出口收敛)、承接 [FEAT-010](FEAT-010-scan-heartbeat.md)(心跳兜底)

## 需求背景 / 现象

aam-parent 扫描"跑很久没结束"。排查:它是一个在途扫描,**scanner 容器在 09:02 被重启**(为上线别的修复),重启**杀死了 aam #34**(卡在 ai_sonnet,117/276 plan)。被杀的扫描:进程没了 → `scan_runs` 行留在 `running`、心跳冻结、**不自动续跑**,只能等 **30 分钟心跳 sweeper** 兜底标 `timed_out`(09:26 才发生)。核心引擎"跑着跑着就死掉/卡住"由此而来。

## 讨论过程 / 根因

FIX-006 让**异常出口**收敛(close_run failed),FEAT-010 让**心跳丢失**兜底(sweeper 30min)。但**进程被 kill 时没有任何 except/finally 能执行**——这是状态机的第四条出口(成功/异常/取消/进程死亡),此前完全没覆盖。结果:重启一次 = 静默丢一次在跑的扫描,且 30 分钟内 UI 仍显示 `running`(盲区)。

## 技术实现(正面修复)

- `scan_resume.reconcile_interrupted_runs(session)`:进程启动时,所有 `status='running'` 的行必是上次进程的孤儿(新进程不可能持有在途扫描)→ 立即收敛为 **`interrupted`**(保留 `current_stage` 显示死在哪),返回其 `(id, service_name, sha)`。
- `main._lifespan`:应用配置覆盖后、启动 sweeper 前调用它;若 `SCAN_RESUME_ON_STARTUP`(默认 True),把可续跑的(服务在 manifest、非 `manual-` 合成 sha)交后台任务 `_resume_interrupted` 重新派发——经 coordinator 提交,靠 `ai_plan_runs`/`interface_risk_runs` 断点跳过已完成的 AI/分级 plan,从断点继续。每个失败隔离 + log,不阻塞启动/服务。
- 配置 `SCAN_RESUME_ON_STARTUP: bool = True`(config.py + .env.example)。
- 新状态值 `interrupted`(终态,sweeper 只碰 `running` 故不受影响);security-platform 前端 `SCAN_STATUS_META` + `ScanRun` 类型已加(灰色「已中断」)。

## 验证方式

```bash
cd backend && pytest app/tests/services/test_scan_heartbeat.py
```
- `test_reconcile_marks_running_as_interrupted`:running→interrupted、保留 current_stage、终态行不动。
- `test_resume_interrupted_dispatches_resumable_only`:真 sha + 在 manifest → 重新派发(用服务分支 ref);`manual-` sha / 不在 manifest → 跳过。
- 全量 987 passed。
- 活体(建议在无扫描运行时部署):重建 scanner 后,重启瞬间残留 `running` 行立即变 `interrupted`,可续跑的自动重新派发(日志 `startup: re-dispatched interrupted scan ...`)。
