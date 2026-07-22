# 扫描失败后 scan_runs 卡在 running(未收敛到终态)

- **编号:** FIX-006
- **日期:** 2026-07-06
- **状态:** 已完成
- **类型:** Bug修复
- **关联 PR / Issue:** 承接 [FEAT-010](FEAT-010-scan-heartbeat.md)(心跳兜底)、[FEAT-011](FEAT-011-scan-progress.md)(当前阶段)
- **防复发档案:** [BUG-002](../bugs/BUG-002-scan-run-not-closed-on-failure.md)

## 需求背景 / 现象

控制台点服务名,「当前扫描」面板一直显示「⟳ 拉取源码」不动。排查发现该次扫描其实早已失败:
手动触发时扫描器无 `GITLAB_ACCESS_TOKEN`,解析不出 aam-parent 的 project_id → 降级为
`project_id=0` + 合成 sha `manual-<ts>` → GitLab archive 下载 404,`_scan_body` 首步 source_fetch
即抛 `NotFoundError`。但 `scan_runs` 行仍是 `status=running / current_stage=source_fetch`,要等
30 分钟心跳 sweeper 才翻 `timed_out`——UI 全程显示"转圈拉源码",读起来像卡死。

## 讨论过程 / 根因

`RealScanner.__call__` 只在 happy path 结尾调 `close_run(status="completed")`;`_scan_body`
抛异常时,`finally` 只取消心跳 beater,**不收敛 run 状态**。于是任何致命错误(source 404、
提取器崩溃、DB 故障)都让 run 行停在 `running` + 最后阶段,直到:①下次触发把它 abort;或
②FEAT-010 心跳 sweeper 30 分钟后判 `timed_out`。即"状态机只在成功路径收敛,失败/异常出口漏收敛"。

> 注:GitLab 404 本身是环境问题(手动触发需 `GITLAB_ACCESS_TOKEN` 解析 project,或用已缓存/真实 sha),
> 不是本 bug 的修复对象;本 FIX 修的是"失败后状态不收敛"这一类。

## 技术实现(正面修复)

- `backend/app/services/scan.py` `__call__`:`await self._scan_body(...)` 包 try:
  - `except asyncio.CancelledError: raise`(supersession 语义不变,留给下次触发 abort / sweeper);
  - `except Exception:` → `close_run(status="failed")` 后 `raise`(best-effort,DB 错不掩盖原异常)。
- `backend/app/services/scan_resume.py` `close_run`:仅 `status=="completed"` 时清 `current_stage`;
  失败/超时/中止**保留**最后阶段,前端得以显示"死在哪一步"。
- 回归测试 `backend/app/tests/services/test_scan.py::test_scan_failure_marks_run_failed_not_left_running`:
  `_FailingSource` 令 fetch 抛错,断言 run 收敛为 `failed` 且 `current_stage=='source_fetch'`。

## 验证方式

```bash
cd backend && pytest app/tests/services/test_scan.py app/tests/services/test_scan_heartbeat.py app/tests/api/test_admin.py
```
- 全量 967 passed;新增回归测试通过。
- 活体:重建重启 scanner 后,用缓存 sha 重触发 aam-parent 走完整流水线;失败场景(假 sha)现在秒级置 `failed` 而非卡 running。
