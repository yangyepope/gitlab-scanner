# findings 最近 N 次扫描过滤(recent_runs)

- **编号:** FEAT-013
- **日期:** 2026-07-07
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** —

## 需求背景

findings 走 `dedup_key` upsert 跨扫描累积、从不删除,`/admin/findings` 查全表,控制台服务
详情页 Findings 标签因此堆满全部历史 finding。用户诉求:只看**最近 3 次扫描**的结果。

根本障碍:`findings` 与 `scan_runs` 之间没有任何关联(FindingRow 只有 `first_seen_sha` /
`last_seen_sha`,无 scan_run 关联),无法回答「最近 N 次扫描包含哪些 finding」。

## 讨论过程

- **要不要 finding×run 关联表?** 不要。用单列 `last_seen_scan_run_id`(最后观测到的 run)即可
  精确支持「最近 N 次」:一条 finding 出现在最近 N 次之一 ⇔ 它最后观测的 run 落在最近 N 个内
  (last_seen 恒为最近观测)。
- **靠 last_seen_sha 反推行不行?** 不行。同一 commit 可能被重复触发扫描(多 run 共享同一 sha),
  按 sha 匹配会误判「本次没扫到」的旧 finding。存精确 run id,从写入源头就精确。
- **「最近 N 次」的口径?** 选「最近 N 次**真正产出过 finding** 的扫描」,而非字面最近 N 个 run。
  原因:失败 / 超时 / 空扫的 run 不成为任何 finding 的 last_seen_scan_run_id,若计入名额,最近
  几次扫描失败就会把列表清空(实测 aam-parent 最近两次扫描失败,字面口径下 recent_runs=1 返回 0)。
  按产出结果计名额,失败扫描自动不占位,更鲁棒、更符合「看最近 3 次结果」的直觉。
- **左侧「问题计数」卡片是否也限定最近 N 次?** 否,保持全量(与用户确认)。

## 技术实现

- `app/db/models.py`:`FindingRow` 加 `last_seen_scan_run_id`(FK→scan_runs.id, ON DELETE SET NULL)
  + 索引 `ix_findings_last_run`。
- 迁移 `c3f9a1e4d7b2_add_findings_last_seen_scan_run_id.py`:batch 加列 / 索引 / FK(SQLite 兼容,
  沿用 e8a79a07a5e7 先例)+ 历史回填(按 `(service_name, last_seen_sha)` 匹配最新 run)。
- `app/services/findings/writer.py`:`upsert_finding(..., scan_run_id=None)`,insert / update 两条
  路径都写;`scan_run_id=None` 时不清空已有值。
- `app/services/scan.py`:`_run_engine(..., run_id=...)`,调用处传 `resume.run_id`,upsert 传 `scan_run_id=run_id`。
- `app/api/routes/admin.py`:`list_findings` 加 `recent_runs`(1–20),子查询取「该服务被 finding
  引用过的 run」中最近 N 个,过滤 `last_seen_scan_run_id IN (...)`;仅 service+recent_runs 同时给出才生效。

详见功能文档 `docs/features/findings-recent-runs.md`。

## 验证方式

```bash
cd backend && pytest app/tests/services/findings/test_writer.py app/tests/api/test_admin.py -q
# 113 passed。关键:test_upsert_records_scan_run_id_on_insert/_on_update/_without_run_id_preserves_prior、
# test_recent_runs_keeps_only_last_n(含失败空扫不占名额断言)、test_recent_runs_ignored_without_service
```

线上(Postgres,aam-parent):迁移 upgrade head → 列 / 索引 / FK 就位,回填 639 行;
`GET /api/admin/findings?service=aam-parent&recent_runs=1` 返回最近一次**产出**扫描的 findings
(最新两次扫描失败也不为空)。
