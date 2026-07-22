# scan-progress(扫描运行详情 / 当前步骤 / 实时进度)

> 位于 admin API / 控制台层:给每次 scan_run 记录"当前执行阶段",并提供单次运行的聚合详情接口,供 security-platform 控制台点服务名后展示"当前扫描过程 + 逐引擎明细"。
> 关联:[FEAT-011](../changelog/FEAT-011-scan-progress.md)、心跳兜底 [scan-heartbeat](scan-heartbeat.md)、成本明细 FEAT-009(复用 `EngineRunDetail`)。

## 需求背景

控制台点服务名进详情页,原来只能看扫描历史列表(状态/sha/耗时/已完成引擎标签),看不到"当前扫描进行到哪一步、每个引擎跑得怎样、是否还活着"。本功能补上:显式"当前阶段"标记 + 单次运行完整详情接口,前端据此渲染阶段进度条 + 逐引擎表 + 存活心跳。

## 数据结构 / 数据库设计

`scan_runs` 新增一列;迁移 `backend/app/db/migrations/versions/b8c4e1f7a2d3_add_scan_run_current_stage.py`(`down_revision = e5b1d3a8c9f4`)。

| 表 / 模型 | 字段 | 类型 | 说明 |
|-----------|------|------|------|
| `scan_runs` | `current_stage` | `String` (nullable) | 正在执行的阶段 id;每个阶段边界写入,clean close 清空,timeout/abort 保留最后阶段(看死在哪) |
| `scan_runs` | `current_stage_started_at` | `DateTime` (nullable) | 当前阶段开始时间,随 `current_stage` 一起写入;供控制台显示「当前阶段/引擎已运行多久」。迁移 `a7f3c2d9b4e1_add_scan_run_current_stage_started_at.py`(FEAT-014) |

阶段 id 取值(顺序):`source_fetch` → `extract_interfaces` → `upsert_interfaces` → `dependency_analysis` → `artifact_discovery` → `knowledge` → `risk_classification` → `engine:<引擎名>`(每引擎)→ `corroboration` → `finding_review`。引擎顺序执行,故"当前引擎"任意时刻唯一。

无新表。`by_engine` 明细复用现有 `scan_engine_runs`(FEAT-009)。

## 配置项

无新增配置项。

## 接口列表

| 方法 | 路径 | 参数 | 返回 | 鉴权 |
|------|------|------|------|------|
| GET | `/api/admin/services/{name}/scan-runs/{run_id}` | path: name, run_id | `ScanRunDetail` | `X-Admin-Token`(路由级) |

`ScanRunDetail`(继承 `ScanRunItem`):`id/service_name/sha/started_at/finished_at/status/engines_completed/phases_completed/resume_count/current_stage/last_heartbeat` + `seconds_since_heartbeat`(running 时 `now-last_heartbeat`)+ `current_stage_elapsed_seconds`(running 且有 `current_stage_started_at` 时 `now-current_stage_started_at`,即**当前引擎已运行多久**——per-engine `elapsed_seconds` 只在引擎跑完才写,故这是正在跑的引擎唯一的实时计时器)+ `findings_count`(= by_engine 发现数之和)+ `by_engine: list[EngineRunDetail]`(引擎/状态/耗时/发现数/token/model)。404 当 run_id 不属于该 service。

`ScanRunItem`(即 `/scan-runs` 列表项)也加了 `current_stage` / `last_heartbeat`(加性),列表/tasks 页可显示"进行中 · 正在执行 X"。

内部函数(`scan_resume.py`):`set_current_stage(session, *, run_id, stage)`——仅 running 行写入,同时戳 `current_stage_started_at=now`;`mark_phase_done`/`mark_engine_done` 同样仅 running 行写入(终态守卫,FIX-010);`close_run` 收尾(completed)清空 `current_stage` 与 `current_stage_started_at`。

`ScanRunDetail` 另有 `stages: list[StageStatus]`(FIX-010):后端从 `status + current_stage` 一处推导的**权威**逐阶段清单,每项 `{key,label,status}`,`status ∈ done|running|failed|pending`。前端「扫描过程」照此渲染,**不再自行按状态推断 ✓**——否则 timed_out/failed 会把没跑到的阶段也打 ✓。计算见 `admin.build_stage_statuses`。

## 与其他模块 / 扫描引擎的交互

- **写入方**:`RealScanner._scan_body`(`scan.py`)在每个阶段边界调 `self._set_stage(resume, stage)`——`resume is None` 跳过、DB 错只 log(进度打点绝不弄挂扫描)。引擎循环内每引擎前写 `engine:<name>`。
- **读取方**:security-platform 后端 `ScannerClient.get_scan_run` → 前端 `ScanRunDetailPanel` 轮询(running 时 4s)。
- **失败降级**:打点失败不影响扫描;详情接口对无 `scan_engine_runs` 的 run 返回空 `by_engine`;`current_stage` 为 null 时前端按"未开始/历史 run"渲染。

## 影响范围

- `backend/app/db/models.py`(`ScanRunRow.current_stage`)
- `backend/app/db/migrations/versions/b8c4e1f7a2d3_add_scan_run_current_stage.py`(新)
- `backend/app/services/scan_resume.py`(`set_current_stage`、`close_run` 清空)
- `backend/app/services/scan.py`(`_set_stage` + 10 处阶段打点)
- `backend/app/api/routes/admin.py`(`ScanRunDetail` + detail 路由;`ScanRunItem` 加字段)
- 测试:`backend/app/tests/api/test_admin.py`、`backend/app/tests/services/test_scan_heartbeat.py`

## 验证方式

```bash
cd backend && pytest app/tests/api/test_admin.py app/tests/services/test_scan_heartbeat.py app/tests/db/test_migrations_match_models.py
```
- 单测:detail 返回 current_stage/by_engine/seconds_since_heartbeat/findings_count,404 覆盖错 service/缺失 id;`set_current_stage` 只改 running 行、`close_run` 清空。
- 活体:`docker compose build scanner && up -d scanner` 后 `curl -H "X-Admin-Token: <token>" .../api/admin/services/aam-parent/scan-runs/<id>` 返回详情(已实测)。

## 修改记录

| 日期 | 变更 | 关联 changelog |
|------|------|----------------|
| 2026-07-06 | 初版:current_stage 列 + 阶段打点 + 单次运行详情接口 | [FEAT-011](../changelog/FEAT-011-scan-progress.md) |
| 2026-07-06 | 扫描失败即收敛:`__call__` 异常出口 `close_run(failed)`;`close_run` 仅 completed 清 `current_stage`,失败保留最后阶段(显示死在哪) | [FIX-006](../changelog/FIX-006-scan-run-not-closed-on-failure.md) |
| 2026-07-07 | 加 `current_stage_started_at` 列 + API `current_stage_elapsed_seconds`:控制台可显示当前引擎(如卡了很久的 ai_sonnet)已运行多久 | [FEAT-015](../changelog/FEAT-015-current-stage-elapsed.md) |
| 2026-07-07 | 修「已超时却每步 ✓」矛盾:API 加权威 `stages` 逐阶段状态(done/running/failed/pending,前端照渲染不再猜);`mark_phase_done`/`mark_engine_done` 加终态守卫 | [FIX-010](../changelog/FIX-010-status-progress-contradiction.md) · [BUG-004](../bugs/BUG-004-status-progress-contradiction.md) |
