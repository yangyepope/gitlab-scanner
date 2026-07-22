# 扫描运行心跳 / 超时兜底(running 卡死自动收敛)

- **编号:** FEAT-010
- **日期:** 2026-07-06
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** —

## 需求背景

security platform 里部分服务的 scan run 一直显示 `running`,永不结束。

根因:`ScanRunRow.status` 在 `scan_resume.open_or_resume_run` 建行时置 `running`,只有
`RealScanner.__call__` 干净返回时才在末尾(`scan.py`)翻成 `completed`。一旦扫描进程死亡
(OOM / 容器重启 / 硬 kill)或任务被硬取消,这行永远停留在 `running`。此前唯一的清理是
机会性的——下一次对同一 service 触发 `/admin/scan` 才把旧 running 行改 `aborted`
(`admin.py`),`scan_resume.py` 文档还明确写着"intentionally no time-based staleness check"。
于是从未被再次触发的 service 会一直 `running`,前端轮询 `/services/{name}/scan-runs` 就一直看到。

## 讨论过程

与用户确认三个设计分叉:
- **存活判定**:选「专用心跳任务 + `last_heartbeat` 列」,而非纯 `started_at` 超时(会误杀 CodeQL ~20min /
  opus 等长但活着的扫描)或只在既有 checkpoint 打点(引擎间隔可达 20–30min,阈值难定)。
- **终态命名**:新增 `timed_out`,与 `aborted`(被新触发顶替)、`failed`(某步骤抛错)语义区分,不复用避免双轨含义。
- **清扫位置**:app lifespan 后台循环,独立于任何触发或前端查看,无人看/无人再触发也能收敛。

## 技术实现

- **schema**:`scan_runs` 加 `last_heartbeat: DateTime(nullable)`;迁移
  `backend/app/db/migrations/versions/e5b1d3a8c9f4_add_scan_run_heartbeat.py`(`down_revision=d4a9c2f1e7b8`,
  ALTER ADD COLUMN)。`status` 新增取值 `timed_out`。
- **心跳产生**(`scan.py`):拆 `__call__` 为瘦壳(开行→起 `_heartbeat_loop` 任务→`try: _scan_body()
  finally: cancel 心跳`)+ `_scan_body`(原扫描主体原样搬入)。任何退出路径都取消心跳任务,杜绝
  残留心跳把死亡运行"续命"。`_heartbeat_loop` 每 `SCAN_HEARTBEAT_INTERVAL_SECONDS` 用独立 session 调 `beat`;
  单次 DB 错只 warn 不退。
- **心跳消费**(`scan_resume.py` + `main.py`):`beat(session, run_id)` 刷新 running 行心跳(终态/不存在则 no-op);
  `sweep_stale_runs(session, timeout_seconds)` 一条 UPDATE 把 `COALESCE(last_heartbeat, started_at)` 陈旧的
  running 行置 `timed_out`+`finished_at`,返回命中数。`main._sweep_loop` 由 `_lifespan` 起停(`SCAN_STALE_SWEEP_ENABLED`
  控制),每 `SCAN_STALE_SWEEP_INTERVAL_SECONDS` 跑一次,单次 pass 出错只 log 不退。`open_or_resume_run` 建行/复用均设 `last_heartbeat`。
- **配置**:`config.py` + `.env.example` 加 `SCAN_HEARTBEAT_INTERVAL_SECONDS`(60)、
  `SCAN_HEARTBEAT_TIMEOUT_SECONDS`(1800)、`SCAN_STALE_SWEEP_INTERVAL_SECONDS`(120)、`SCAN_STALE_SWEEP_ENABLED`(true)。
- 功能文档:`docs/features/scan-heartbeat.md`。

## 验证方式

```bash
cd backend && pytest app/tests/services/test_scan_heartbeat.py app/tests/services/test_scan_resume.py app/tests/services/test_scan.py
```

- 新增 `test_scan_heartbeat.py`(11 例):心跳初始化/刷新、`beat` 对终态行 no-op、`sweep_stale_runs` 各边界
  (陈旧→timed_out、新鲜→不动、终态→不动、`last_heartbeat=NULL` 回退 started_at、空表返回 0),以及起真实
  `_sweep_loop` 端到端把陈旧行收敛为 `timed_out`。
- 迁移实测:含 `scan_runs`(无 last_heartbeat)且 `alembic_version=d4a9c2f1e7b8` 的库 `alembic upgrade head`
  → 列加上、版本升到 `e5b1d3a8c9f4`(与 FIX-003 部署路径一致)。
- 全量 `pytest`:955 passed。
