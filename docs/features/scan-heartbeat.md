# scan-heartbeat(扫描运行心跳 / 超时兜底)

> 位于后处理/运维层:给 `scan_runs` 加进程存活心跳 + 后台清扫,兜底那些进程死亡后卡在 `running` 的运行记录。
> 关联:[FEAT-010](../changelog/FEAT-010-scan-heartbeat.md)(变更日志)。checkpoint/resume 机制见 [checkpoint-resume](checkpoint-resume.md)(如存在)。

## 需求背景

`ScanRunRow.status` 在 `scan_resume.open_or_resume_run` 建行时置 `running`,只有 `RealScanner.__call__`
干净返回时才在末尾翻成 `completed`。一旦扫描进程被杀(OOM / 容器重启 / 硬 kill)或任务被硬取消,
这行会永远停留在 `running`。此前唯一的清理是机会性的——下一次对同一 service 触发 `/admin/scan` 时把
旧 running 行改成 `aborted`;从未被再次触发的 service 会一直显示 `running`,security platform 轮询
`/services/{name}/scan-runs` 就一直看到 running。本功能加入进程心跳 + 后台清扫,让死亡运行被自动收敛。

## 数据结构 / 数据库设计

`scan_runs` 表新增一列;迁移文件:`backend/app/db/migrations/versions/e5b1d3a8c9f4_add_scan_run_heartbeat.py`
(`down_revision = d4a9c2f1e7b8`,ALTER TABLE ADD COLUMN,可空)。

| 表 / 模型 | 字段 | 类型 | 说明 |
|-----------|------|------|------|
| `scan_runs` | `last_heartbeat` | `DateTime` (nullable) | 心跳任务每 `SCAN_HEARTBEAT_INTERVAL_SECONDS` 刷新为 now;清扫按 `COALESCE(last_heartbeat, started_at)` 判断陈旧 |

`status` 取值新增 `timed_out`(清扫判定为死亡的运行)。原有 `running`/`completed`/`failed`/`aborted` 不变。

## 配置项

均在 `backend/app/core/config.py`,已同步 `.env.example`(注释形式)。

| 配置项 | 默认值 | 说明 |
|--------|--------|------|
| `SCAN_HEARTBEAT_INTERVAL_SECONDS` | 60 | 每个扫描的心跳任务刷新 `last_heartbeat` 的间隔(≥5) |
| `SCAN_HEARTBEAT_TIMEOUT_SECONDS` | 1800 | 心跳(或 started_at)超过此值的 running 行判死→`timed_out`;需 >> interval,且大于最长阻塞式同步段(extractor 占事件循环期间无法心跳),故默认 30 分钟(≥60) |
| `SCAN_STALE_SWEEP_INTERVAL_SECONDS` | 120 | 后台清扫循环的周期(≥10) |
| `SCAN_STALE_SWEEP_ENABLED` | true | 后台清扫总开关(测试/一次性任务可关) |

## 接口列表

无对外新增接口。`GET /admin/services/{name}/scan-runs` 透传 `status`,`timed_out` 自然出现在返回中(前端需渲染该状态值)。

内部函数契约(`backend/app/services/scan_resume.py`):

| 函数 | 签名 | 说明 |
|------|------|------|
| `beat` | `beat(session, *, run_id)` | 把 running 行的 `last_heartbeat` 刷为 now;行不存在或已终态则 no-op |
| `sweep_stale_runs` | `sweep_stale_runs(session, *, timeout_seconds, now=None) -> int` | 一条 UPDATE 把陈旧 running 行置 `timed_out`+`finished_at`,返回命中数 |

## 与其他模块 / 扫描引擎的交互

- **心跳产生**:`RealScanner.__call__` 开好 `scan_runs` 行后,起一个 `asyncio` 任务 `_heartbeat_loop(run_id)`,
  每 interval 用独立 session 调 `beat`。整段扫描包在 `try/finally` 中,**任何退出路径**(正常返回 / 异常 /
  supersession 的 `CancelledError`)都会 `cancel()` 心跳任务 —— 否则残留心跳会让死亡运行"看着活着",清扫永远抓不到。
- **心跳消费(清扫)**:`app.main._sweep_loop` 由 `_lifespan` 在 `SCAN_STALE_SWEEP_ENABLED` 时起动,
  每 `SCAN_STALE_SWEEP_INTERVAL_SECONDS` 调 `sweep_stale_runs`。lifespan 退出时 `cancel()` 该任务。
- **失败降级**:
  - 单次心跳 DB 出错 → 只 `warning`,循环继续(避免一次抖动把活着的运行误判成陈旧)。
  - 单次清扫 pass 出错 → `logger.exception` 后循环继续(一次 DB 故障不永久停用清扫)。
  - `open_or_resume_run` 建行失败(`resume is None`)→ 不起心跳、不影响扫描主体(与原有降级一致)。
  - `COALESCE(last_heartbeat, started_at)` 兜住迁移前旧行(列为 NULL)与首拍前就死掉的行。

## 影响范围

- `backend/app/db/models.py` — `ScanRunRow` 加 `last_heartbeat` 列 + Lifecycle docstring
- `backend/app/db/migrations/versions/e5b1d3a8c9f4_add_scan_run_heartbeat.py` — 新迁移
- `backend/app/services/scan_resume.py` — `beat` / `sweep_stale_runs`;`open_or_resume_run` 建行/复用均设心跳;模块 docstring
- `backend/app/services/scan.py` — 拆瘦 `__call__`(起停心跳)+ `_scan_body`(原扫描主体)+ `_heartbeat_loop`
- `backend/app/core/config.py` + `.env.example` — 4 个配置项
- `backend/app/main.py` — `_sweep_loop` + `_lifespan` 起停
- 测试:`backend/app/tests/services/test_scan_heartbeat.py`

## 验证方式

```bash
cd backend
pytest app/tests/services/test_scan_heartbeat.py app/tests/services/test_scan_resume.py app/tests/services/test_scan.py
```

- 迁移(真实 prod 路径:已 stamp 的库 → upgrade):在一个含 `scan_runs`(无 `last_heartbeat`)且 `alembic_version=d4a9c2f1e7b8` 的库上 `alembic upgrade head`,确认列被加上、版本升到 `e5b1d3a8c9f4`(已实测)。
- 行为:`test_sweep_loop_reclaims_stale_row` 起真实 `_sweep_loop`,把一行 `last_heartbeat` 设为 1 小时前,断言在一个清扫周期内被置 `timed_out`。
- 手工:把 timeout/interval 调小,INSERT 一行 `status='running', started_at=很久以前, last_heartbeat=NULL`,起 uvicorn,一个周期后查库该行变 `timed_out`;`GET /admin/services/{name}/scan-runs` 返回 `timed_out`。

## 修改记录

| 日期 | 变更 | 关联 changelog |
|------|------|----------------|
| 2026-07-06 | 初版:心跳列 + beater + 后台清扫,running 卡死自动收敛为 timed_out | [FEAT-010](../changelog/FEAT-010-scan-heartbeat.md) |
| 2026-07-07 | 启动对账:进程崩溃/重启后,残留 `running` 行(第四条出口)启动即收敛为 `interrupted`(消灭 30min 盲区)并按断点自动续跑;新增 `SCAN_RESUME_ON_STARTUP` | [FIX-009](../changelog/FIX-009-startup-resume-interrupted.md) |
