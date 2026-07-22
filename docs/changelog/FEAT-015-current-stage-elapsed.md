# 控制台显示「当前引擎已运行多久」(current_stage_elapsed)

- **编号:** FEAT-015
- **日期:** 2026-07-07
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** —

## 需求背景

aam-parent(大 Java monorepo)扫描持续显示运行中 8h49m,当前引擎 `ai_sonnet` 从 08:24 跑到现在(≈8h25m)仍无结果,控制台「逐引擎明细」里正在跑的引擎**没有耗时**——因为 per-engine 的 `elapsed_seconds`(写入 `scan_engine_runs`)只在引擎**跑完**才落库,已完成的 CodeQL/Trivy/… 有耗时,正在跑的 ai_sonnet 什么都不显示。运维因此无法判断「当前这一步跑了多久、是不是卡了」。

诉求:让控制台能看到当前正在执行的阶段/引擎已运行多久。

## 技术实现

给 `current_stage` 配一个开始时间戳,API 层算出「当前阶段已运行秒数」:

- `scan_runs` 新增 `current_stage_started_at`(DateTime, nullable)。迁移 `a7f3c2d9b4e1_add_scan_run_current_stage_started_at.py`(`down_revision=c3f9a1e4d7b2`,当前 head)。
- `scan_resume.set_current_stage` 在写 `current_stage` 时一并戳 `current_stage_started_at=now`;`close_run(completed)` 一并清空二者(失败/超时/abort 保留,看死在哪)。
- `admin.get_scan_run` 的 `ScanRunDetail` 加 `current_stage_elapsed_seconds`:run 为 running 且有 `current_stage_started_at` 时 = `now - current_stage_started_at`。引擎顺序执行,故该值即「当前引擎已运行多久」。

前端在「正在执行:执行引擎 ai_sonnet」那一行显示 `current_stage_elapsed_seconds`,配合已有的 `seconds_since_heartbeat`(最后活动),即可一眼判断卡没卡。

## 验证方式

```bash
cd backend && pytest app/tests/api/test_admin.py app/tests/services/test_scan_heartbeat.py app/tests/db/test_migrations_match_models.py
```

覆盖:seed 一个 running run(`current_stage_started_at=now-90s`)→ detail 返回 `current_stage_elapsed_seconds>=90`;`set_current_stage` 戳时间戳、`close_run(completed)` 清空;migration tripwire(upgrade head 建出全部模型表)。

活体:`docker compose build scanner && up -d scanner`,`curl -H "X-Admin-Token: <token>" .../api/admin/services/aam-parent/scan-runs/<id>`,running 时返回非空 `current_stage_elapsed_seconds`。

## 备注(aam-parent 卡住的排查线索,非本次修复范围)

- `最后活动 891s 前` > 心跳间隔 60s(且 > 单次 LLM 300s 超时)——心跳 15 分钟没落库,更像**卡住**而非单纯慢;30 分钟(`SCAN_HEARTBEAT_TIMEOUT_SECONDS=1800`)后 sweeper 会把它标 `timed_out`。
- AI 引擎按 interface×category×dual-pass 展开成大量 plan(concurrency=`AI_ENGINE_CONCURRENCY`,默认 3),每 plan 含 1 次扫描 + N 次 verifier 串行调用;大仓 plan 数很大,本就慢。看真实进度可 grep 日志 `AIEngine progress:`(带 elapsed/eta)。
- 若确认卡死:`触发扫描` 会 abort 旧 running 行开新行(admin.trigger_scan)。是否要给 AI 引擎加整体预算/自动放弃,另议。

功能文档:[docs/features/scan-progress.md](../features/scan-progress.md)。
