# 扫描并发上限可配置(MAX_CONCURRENT_SCANS)

- **编号:** FEAT-014
- **日期:** 2026-07-07
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** —

## 需求背景

大仓(aam-parent)扫描持续显示 running,同时一次 webhook 命中的多个服务被 `asyncio.gather(*coordinator.submit(sc))` 一次性提交、`submit` 收到即 `create_task` 起跑——跨服务**无并发上限**。控制台因此看不清"开了几个并发 agent",多服务同时占 CPU / LLM 配额。用户诉求:同一时间默认只扫一个服务,并发数从前端平台可配、不重启。

注:单次扫描内 AI 引擎的并发(`AI_ENGINE_CONCURRENCY` 默认 3,即用户口中的"几个 agent")早已可经 `PUT /api/admin/config` 运行时配置;本次补的是**跨服务**并发这一层。

## 技术实现

在 `ScanCoordinator` 的唯一派发入口 `_run` 处加并发闸门(所有入口——webhook、`admin.trigger_scan`、`GroupScheduler`——都经此):

- 新增 `MAX_CONCURRENT_SCANS`(`core/config.py`,默认 1,`ge=1,le=32`),纳入 `config_store._CATEGORY` 的 `resources` 分类,同步 `.env.example`。
- `ScanCoordinator(scanner, *, max_concurrent: Callable[[], int] | None)`,缺省 `lambda: settings.MAX_CONCURRENT_SCANS`——**live 读**,控制台改了在下次 slot 释放/派发时对排队服务生效,无需重启。
- `_acquire_slot` / `_release_slot` 用活跃计数 + `asyncio.Condition` 实现;`_run` 在翻 RUNNING、动 DB **之前**抢 slot,故排队服务不显示为 running,控制台同一时刻至多见 `MAX_CONCURRENT_SCANS` 个 running。
- 取消安全:计数仅在 `wait_for` 返回后自增(其间无 await,原子),排队中被 supersede 的任务在 await 处抛 `CancelledError`、永不起跑、不漏减 slot,状态由 done-callback 修正为 CANCELLED。

`main.py` 的 `ScanCoordinator(scanner)` 无需改动(缺省 callable 已读 settings)。

## 验证方式

```bash
cd backend && pytest app/tests/services/test_coordinator.py app/tests/services/test_config_store.py
```

新增/更新用例:cap=1 三服务串行、任一时刻仅 1 个 started;cap=2 两服务重叠;排队中被 supersede 的服务永不起跑且落 CANCELLED。全量 `app/tests/{api,services}` 976 passed。

手动:`PUT /api/admin/config {"updates":{"MAX_CONCURRENT_SCANS":1}}` → 触发多服务 webhook → `scan_runs` 同一时刻至多 1 行 `status='running'`。

功能文档:[docs/features/scan-concurrency.md](../features/scan-concurrency.md)。
