# 扫描运行详情 / 当前步骤 / 实时进度

- **编号:** FEAT-011
- **日期:** 2026-07-06
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** 跨仓库(security-platform 后端代理 + 前端面板);复用 FEAT-009 成本明细,承接 [FEAT-010](FEAT-010-scan-heartbeat.md) 心跳字段

## 需求背景

控制台(security-platform)点服务名进详情页,原来只有扫描历史列表——每次 run 只有状态/sha/耗时/已完成引擎标签,**看不到当前扫描进行到哪一步、每个引擎跑得怎样、是否还活着**。需求:点服务名能看到详细扫描信息 + 过程信息 + 当前扫描详情。

## 讨论过程

与用户确认三点:①过程信息用"聚合现有数据 + 显式当前步骤标记"(不做实时日志流);②前端轮询详情接口,running 时加快;③三层都做(scanner 后端 → platform 后端代理 → 前端)。数据流实探确认:platform 是纯代理,不存扫描数据,前端 → platform `/api/v1/security/*` → `ScannerClient` → scanner `/api/admin/*`。scanner 引擎顺序执行,故"当前引擎"任意时刻唯一。

## 技术实现(scanner 侧,本仓库)

- **schema**:`scan_runs.current_stage: String(nullable)`,迁移 `b8c4e1f7a2d3`(← e5b1d3a8c9f4)。
- **打点**:`scan_resume.set_current_stage(run_id, stage)`(仅 running 行);`RealScanner._set_stage` 在 `_scan_body` 的 10 个阶段边界调用(source_fetch/extract_interfaces/upsert_interfaces/dependency_analysis/artifact_discovery/knowledge/risk_classification/`engine:<name>`/corroboration/finding_review);`close_run` 收尾清空;打点失败只 log,绝不弄挂扫描。
- **接口**:`GET /api/admin/services/{name}/scan-runs/{run_id}` → `ScanRunDetail`(= `ScanRunItem` + current_stage + last_heartbeat + seconds_since_heartbeat + findings_count + by_engine[])。`by_engine` 复用 `EngineRunDetail` 及 `cost_runs` 的分组组装写法。`ScanRunItem`/列表接口加性暴露 current_stage/last_heartbeat。

> security-platform 侧改动(`ScannerClient.get_scan_run`、`/security/services/{name}/scan-runs/{id}` 路由、前端 `ScanRunDetailPanel` + `useScanRunDetail` 动态轮询 + 阶段进度条)记录在该仓库 `document/changelog/`。

## 验证方式

```bash
cd backend && pytest app/tests/api/test_admin.py app/tests/services/test_scan_heartbeat.py app/tests/db/test_migrations_match_models.py
```
- 全量 966 passed;新增 detail + set_current_stage 单测通过。
- 活体:scanner 重建重启后迁移升到 `b8c4e1f7a2d3`、`current_stage` 列就位;`curl` detail 接口返回聚合 JSON;platform 代理 `curl` 同样返回(均已实测)。
- 前端:`tsc --noEmit` + `vite build` 均通过。
