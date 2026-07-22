# 扫描任务触发来源记录(scan_runs trigger metadata)

- **编号:** FEAT-016
- **日期:** 2026-07-08
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** —(消费方:security-platform FEAT-008)

## 需求背景

扫描既可由 GitLab webhook 自动触发(push / merge_request),也可由 `POST /admin/scan` 手动触发。每次扫描进入 `ScannerFn.__call__` 时都携带一个 `ChangeEvent`(含 `event_type` / `actor` / `ref` / `mr_iid` / `triggered_at`),但 `scan_runs` 只落了 sha/status/阶段,把触发来源整个丢弃了。控制台任务列表 / 详情面板因此无法区分「自动 vs 手动」,也看不到触发人、分支、MR。

## 技术实现

把触发来源落到 `scan_runs`,开新行时从 `ChangeEvent` 取值:

- `scan_runs` 新增 5 可空列:`trigger_type`(push/merge_request/manual)、`trigger_actor`、`trigger_ref`、`trigger_mr_iid`、`triggered_at`。迁移 `d7e2f9a1c4b8_add_scan_run_trigger_meta.py`(`down_revision=a7f3c2d9b4e1`,当前 head)。
- **手动 vs 自动不靠 `actor=='admin'`**:手动扫描的合成事件复用 `event_type='push'` 以匹配调度逻辑,无法据此区分。`ChangeEvent` 加显式 `manual: bool`(`app/models/event.py`),`admin.trigger_scan` 构造合成事件时置 `manual=True`;派生 `trigger_type = 'manual' if event.manual else event.event_type`。
- `scan_resume.open_or_resume_run` 新增关键字参 `event: ChangeEvent | None = None`,**仅开新行(fresh)时**写触发字段;**resume 分支不覆盖**——首次是什么触发的就保持,崩溃后被别的方式重扫接管同一行也不改写来源。调用点 `scan.py __call__` 传 `event=sc.event`。
- `admin.ScanRunItem`(及继承它的 `ScanRunDetail`)暴露 5 字段;`list_scan_runs` / `get_scan_run` 两处构造回填。

全部可空:存量行 + 极端降级路径(未拿到 event)为 NULL,下游前端渲染「未知 / —」。

## 验证方式

```bash
cd backend && pytest app/tests/services/test_scan_trigger_meta.py app/tests/services/test_scan_heartbeat.py app/tests/db/test_migrations_match_models.py
```

覆盖:push/merge_request/manual 事件开新行落对应 `trigger_type` + actor/ref/mr_iid;无 event 全 NULL;**resume 不覆盖首次来源**(push→manual 重扫后仍是 push/alice);migration tripwire(upgrade head 建出全部模型列)。

离线迁移 SQL:`alembic upgrade a7f3c2d9b4e1:d7e2f9a1c4b8 --sql` / `downgrade` 生成的 ADD/DROP COLUMN 正确,单一 head。

活体:`docker compose build scanner && up -d scanner`(entrypoint 自动 `alembic upgrade head`),手动触发一次 → 查 `scan_runs` 该行 `trigger_type='manual' trigger_actor='admin'`;webhook push → `trigger_type='push'` + 真实 actor/ref。
