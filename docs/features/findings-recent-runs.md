# findings 最近 N 次扫描过滤(recent_runs)

> 位于「后处理 / API」阶段:给每条 finding 记录「最后一次被哪个 scan_run 观测到」,
> 让 `/admin/findings` 能按「最近 N 次真正产出结果的扫描」筛选,支撑控制台服务详情页
> Findings 标签只看近期结果、不被全量历史累积淹没。
> 关联:[FEAT-013](../changelog/FEAT-013-findings-recent-runs.md)、[ADR-0013](../adr/ADR-0013-findings-model.md)(findings 模型)。

## 需求背景

findings 走 `dedup_key` upsert **跨扫描累积、从不删除**(见 findings/review.py "we NEVER
delete a finding"),`/admin/findings` 查全表,控制台服务详情页因此堆满全部历史 finding
(如依赖升级后旧版本 CVE 仍在列)。用户诉求:Findings 标签只看**最近 3 次扫描**的结果。

根本障碍:`findings` 表与 `scan_runs` 之间**没有任何关联**,无法回答「最近 N 次扫描包含哪些
finding」。本功能补上这条关联并提供过滤参数。

## 数据结构 / 数据库设计

新增列 `findings.last_seen_scan_run_id`,记录**最后一次观测到该 finding 的 scan_run**。

为什么存精确 run id 而非靠 `last_seen_sha` 反推:同一 commit 可能被重复触发扫描(多个 run
共享同一 sha),按 sha 匹配会把「本次没扫到」的旧 finding 误算进最近扫描。存精确 run id 从
写入源头就精确。

为什么单列即可支持「最近 N 次」:一条 finding「出现在最近 N 次扫描之一」等价于「它最后一次被
观测到的 run 落在最近 N 个 run 内」——`last_seen` 恒为最近观测,若最近观测都不在最近 N 次里,
更早的观测更不可能在。故无需 finding×run 关联表。

| 表 / 模型 | 字段 | 类型 | 说明 |
|-----------|------|------|------|
| `findings` | `last_seen_scan_run_id` | `int \| None` FK→`scan_runs.id` (ON DELETE SET NULL) | 最后观测到该 finding 的 run;NULL=尚未在带 run 上下文的扫描里出现过 |

索引:`ix_findings_last_run (last_seen_scan_run_id)`。
迁移:`backend/app/db/migrations/versions/c3f9a1e4d7b2_add_findings_last_seen_scan_run_id.py`
(加列 + 索引 + FK + 历史回填:按 `(service_name, last_seen_sha)` 匹配该服务 sha 相同、
`started_at` 最新的 run;匹配不到的旧行保持 NULL,下次扫描精确刷新)。

## 配置项

无。「最近 N 次」的 N 由前端以查询参数传入(security-platform 前端常量 `RECENT_SCAN_RUNS=3`)。

## 接口列表

| 方法 | 路径 | 参数 | 返回 | 鉴权 |
|------|------|------|------|------|
| GET | `/api/admin/findings` | 新增 `recent_runs: int \| None` (1–20) | `FindingsListResponse` | X-Admin-Token |

`recent_runs` 语义:**仅当同时给出 `service` 时生效**。只返回该服务「最近 N 次**真正产出过
finding** 的扫描」里出现过的 finding。名额只在「被某条 finding 引用过的 run」里数——失败 /
超时 / 空扫的 run 不成为任何 finding 的 `last_seen_scan_run_id`,自动不占名额,避免最近几次
扫描失败就把列表清空。不给 `recent_runs` 时行为完全不变(全量)。

## 与其他模块 / 扫描引擎的交互

- **写入**:`RealScanner._run_engine(..., run_id=resume.run_id)` → `upsert_finding(..., scan_run_id=run_id)`。
  两条路径(insert / update)都落 `last_seen_scan_run_id`;离线 / 无 run 场景传 None,writer 保留旧值(不清空)。
- **查询**:`list_findings` 用子查询取「该服务被 finding 引用过的 run」中 `started_at` 最近 N 个,
  过滤 `last_seen_scan_run_id IN (...)`。
- **失败降级**:`recent_runs` 缺省 / 不给 service → 不过滤(全量);给了但该服务无任何产出 run → 返回空集。

## 影响范围

- `app/db/models.py`(FindingRow 加列 + 索引)
- `app/db/migrations/versions/c3f9a1e4d7b2_*.py`(迁移 + 回填)
- `app/services/findings/writer.py`(upsert_finding 落 scan_run_id)
- `app/services/scan.py`(_run_engine 透传 run_id)
- `app/api/routes/admin.py`(list_findings 加 recent_runs 过滤)
- 下游:security-platform 代理层 + 前端服务详情页 Findings 标签(见 security-platform 文档)。

## 验证方式

```bash
cd backend && pytest app/tests/services/findings/test_writer.py app/tests/api/test_admin.py -q
# 关键用例:
#  - test_upsert_records_scan_run_id_on_insert / _on_update / _without_run_id_preserves_prior
#  - test_recent_runs_keeps_only_last_n(含「最新失败空扫不占名额」断言)
#  - test_recent_runs_ignored_without_service
```

线上验证(Postgres):`GET /api/admin/findings?service=aam-parent&recent_runs=1` 返回最近一次
产出扫描的 findings(即便最新两次扫描失败也不为空)。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-07 | 新建:last_seen_scan_run_id + recent_runs 过滤(按产出结果的扫描计名额) | FEAT-013 |
| 2026-07-07 | AI finding 的 `last_seen_scan_run_id` 改在**断点 checkpoint** 就写(与 scan 裁决/interface 归属同事务);此前只在 RealScanner 后一步写,run 中途挂掉→续跑跳过→AI finding 永久留 NULL(既漏 recent_runs 过滤又漏裁决)。工具引擎仍在 `_run_engine` 写(其 `ScanResult.persisted=False`)。 | FIX-011、BUG-003 |
| 2026-07-08 | **`finding-runs` 端点(批次 pill)口径调整**:由 INNER JOIN「仅列产出过的 run」改为 LEFT JOIN「有匹配产出的 run ∪ 已完成的 run」——completed 零产出批次显示 0(与「扫描历史」编号对齐)、failed 但失败前已写库有产出的批次保留(如 #30)、aborted/失败零产出排除;筛选下沉到 JOIN 的 ON 防退化为 INNER。前端 pill limit 3→20 覆盖较早产出批次,加「非累计」说明。**注意**:此项只改 `finding-runs` 端点,`recent_runs` 过滤参数语义不变。 | REFACTOR-002 |
