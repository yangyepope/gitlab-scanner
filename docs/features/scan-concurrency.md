# 扫描并发上限(scan-concurrency)

> 位置:调度层——`ScanCoordinator` 在每次扫描派发的唯一入口处限制**同时扫描的服务数**。
> 关联:[FEAT-014](../changelog/FEAT-014-max-concurrent-scans.md)、[FEAT-008](../changelog/FEAT-008-runtime-config.md)(运行时可配置)、ADR-0008(supersession/dedup)。

## 需求背景

一次 webhook 命中的多个服务由 [webhook.py](../../backend/app/api/routes/webhook.py) `asyncio.gather(*submit)` 一次性提交,而 `coordinator.submit` 收到即 `create_task` 起跑——**跨服务无并发上限**。大仓(如 aam-parent)扫描本就慢,再叠加多个服务同时 running,控制台看不清"到底开了几个并发 agent",且抢占 CPU / LLM 配额。

诉求:同一时间默认只扫一个服务(最易观察),并发数可从控制台调,不必重启。

## 数据结构 / 数据库设计

无 DB schema 变更,无 Alembic 迁移。仅在 `ScanCoordinator` 进程内新增一个活跃计数 + `asyncio.Condition` 作为闸门。

## 配置项

| 配置项 | 默认值 | 说明 |
|--------|--------|------|
| `MAX_CONCURRENT_SCANS` | `1` | 同时扫描的服务数上限(`ge=1, le=32`)。默认 1=严格一个一个扫,超出的服务排队。已同步 `.env.example`,并纳入 `config_store._CATEGORY` 的 `resources` 分类,可经 `PUT /api/admin/config` 运行时覆盖。 |

**注意**:这是**跨服务**并发;单次扫描内 AI 引擎的并发 LLM 调用另有 `AI_ENGINE_CONCURRENCY`(默认 3)、复核 `AI_FINDING_REVIEW_CONCURRENCY`、分级 `RISK_CLASSIFIER_CONCURRENCY` 等,均早已可运行时配置。

## 接口列表

无新增接口。复用 [FEAT-008](../changelog/FEAT-008-runtime-config.md) 的 `GET/PUT /api/admin/config`:
- `PUT /api/admin/config` body `{"updates":{"MAX_CONCURRENT_SCANS":1}}` 即可改并发上限。

内部契约(`coordinator.py`):
- `ScanCoordinator(scanner, *, max_concurrent: Callable[[], int] | None)`——`max_concurrent` 为返回上限的可调用对象,缺省读 `settings.MAX_CONCURRENT_SCANS`(故 live 生效)。
- `_acquire_slot()` / `_release_slot()`——`_run` 在翻 RUNNING、动 DB **之前**先抢 slot;排队中的服务不会显示为 running。

## 与其他模块 / 扫描引擎的交互

- **上游**:所有派发入口——webhook fan-out、`admin.trigger_scan`、`GroupScheduler.scan_group`——都经 `coordinator.submit` → `_run`,故闸门是唯一收敛点,不需各入口各加判断。
- **配额读取**:`_acquire_slot` 的等待谓词每次唤醒都调 `_max_concurrent()` 读 live 值;控制台调大上限后,在下一次 slot 释放(`_release_slot` 的 `notify_all`)或下一次派发时对仍排队的服务生效,无需重启。调小则新扫描更少起跑。
- **取消 / supersession**:排队中(尚未抢到 slot)被取消的任务在 `_acquire_slot` 的 await 处抛 `CancelledError`,永不调用 scanner、不占 slot;其状态停在 QUEUED,由 `_make_finalizer` done-callback 修正为 CANCELLED。计数只在 `wait_for` 返回后自增(其间无 await,原子),故被取消的等待者绝不会漏减 slot。
- **失败降级**:与既有一致——scanner 抛异常 → task FAILED;`_release_slot` 在 `_run` 的外层 `finally` 里始终释放 slot。

## 影响范围

- `backend/app/core/config.py` — 新增 `MAX_CONCURRENT_SCANS` 字段
- `backend/app/services/coordinator.py` — 构造增 `max_concurrent`;新增 `_acquire_slot`/`_release_slot`;`_run` 在闸门后执行
- `backend/app/services/config_store.py` — `_CATEGORY` 加 `MAX_CONCURRENT_SCANS`(resources)
- `.env.example` — 加注释项
- 波及既有功能:webhook 多服务派发由"全部并发"变为"受上限约束"(默认 1);`main.py` 的 `ScanCoordinator(scanner)` 无需改(缺省 callable 读 settings)。
- 测试:`backend/app/tests/services/test_coordinator.py`

## 验证方式

```bash
cd backend && pytest app/tests/services/test_coordinator.py
```

覆盖:cap=1 三服务串行不重叠、cap=2 两服务重叠、排队中被 supersede 的服务永不起跑且落 CANCELLED。

手动:`curl -X PUT /api/admin/config -H 'X-Admin-Token: …' -d '{"updates":{"MAX_CONCURRENT_SCANS":1}}'`,触发多服务 webhook,查 `scan_runs` 表同一时刻至多 1 行 `status='running'`。

## 修改记录

| 日期 | 变更 | 关联 changelog |
|------|------|----------------|
| 2026-07-07 | 初版:coordinator 加跨服务并发闸门 + `MAX_CONCURRENT_SCANS`(默认 1,可运行时配置) | [FEAT-014](../changelog/FEAT-014-max-concurrent-scans.md) |
