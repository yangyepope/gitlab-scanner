# DAST 触发轨道 + 持久化

- **编号:** FEAT-035
- **日期:** 2026-07-16
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** [DISC-005](DISC-005-strix-kali-dast-integration.md)、[FEAT-033](FEAT-033-dast-target-scope.md)、[FEAT-034](FEAT-034-dast-nuclei-engine.md)

## 需求背景

FEAT-033 建了授权闸、FEAT-034 建了 nuclei 引擎,但引擎还没有自动调用者、findings 也不落库。本次补上 out-of-band DAST 触发轨道:授权 → 跑引擎 → 持久化,并暴露 admin 触发/历史端点。

功能文档:[docs/features/dast-target-scope.md](../features/dast-target-scope.md)(触发轨道章节)。

## 讨论过程 / 关键决策

**独立 `dast_runs` 表,不复用 `scan_runs`。** SAST 的 `scan_runs` 是源码驱动(有 sha、有 extract/knowledge/引擎流水线阶段),其进度视图由后端从 `status + current_stage` 单一权威派生(FIX-010)。DAST 是靶子驱动、无 sha、无那套阶段——塞进 `scan_runs` 会让 `build_stage_statuses` 给 DAST 行渲染出一堆不存在的 SAST 阶段。两套生命周期分表,各自单一权威,互不污染。

**DAST findings 以 `scan_run_id=None` 落库。** `upsert_finding` 的 observation 登记(`finding_scan_runs`)在 `scan_run_id=None` 时跳过,所以 DAST findings 正常 upsert/去重/进 findings 列表(engine=`nuclei`),但不进 SAST 的「最近 N 次扫描」观测表(那本就是 SAST run 语义)。DAST 的 run 记录(靶子/状态/每引擎结果/计数)全在 `dast_runs`。

**去重键含 `file_path`:nuclei 把 matched-at URL 写进 `file_path`。** `compute_dedup_key` = project|service|engine|rule_id|file_path|line。若 file_path=None,同一 template 在不同 URL 的命中会塌成一条(漏)。DAST findings 不走 SAST 的 L2 接口归属(那只在 RealScanner 里跑),所以把 URL 放 file_path 安全,且让不同 URL 的命中保持 distinct。

## 数据结构 / 数据库设计

| 表 / 模型 | 字段 | 说明 |
|-----------|------|------|
| `dast_runs`(`DastRunRow`,新增)| id / project / service_name / target_url / status(running·completed·failed·skipped)/ skip_reason / engines(JSON)/ findings_total / triggered_by / started_at / finished_at | DAST 扫描自身记录;`skip_reason` 让未授权成为可区分审计行(FIX-007) |

Alembic:`backend/app/db/migrations/versions/a3b8e2c1d5f9_add_dast_runs.py`(head 从 FEAT-033 的 `f2a9c6d4e7b1` 递进)。migrations-match-models tripwire(FIX-005)已过。

## 接口列表

| 方法 | 路径 | 参数 | 返回 | 鉴权 |
|------|------|------|------|------|
| POST | `/admin/services/{name}/dast-scan` | `?project=`(名字跨项目唯一可省)| `{service, project, accepted}` | X-Admin-Token |
| GET | `/admin/services/{name}/dast-runs` | `?project=` `?limit=` | `{total, items[DastRunItem]}` | X-Admin-Token |

触发端点起 background asyncio task 跑 `run_dast_scan`(nuclei 可能 30min,不阻塞请求),立即返回 accepted;客户端轮询 dast-runs 看状态。任务强引用存 `_DAST_TASKS` 防 GC,done 回调记录逃逸异常。

核心编排契约:

```python
# app/services/dast/runner.py
async def run_dast_scan(session_factory, *, project, service_name, triggered_by=None) -> int
```

## 与其他模块 / 扫描引擎的交互

- **授权**:`run_dast_scan` 先过 `resolve_dast_target`(FEAT-033);拒绝 → 落 `skipped` 行(带 reason),不发包。
- **引擎**:`_build_dast_engines()` 目前 = `[NucleiEngine()]`;每引擎失败隔离(返回 ScanResult 不抛),单引擎 error 不影响 run 完成(status 仍 completed,该引擎条目记 engine_error)。
- **持久化**:findings 经 `upsert_finding(scan_run_id=None)`;per-engine 结果写 `dast_runs.engines` JSON。
- **收敛**:成功/异常都在 finally 段落 close 行(FIX-006 单出口,不留 running 孤儿)。

## 影响范围

- 模型/迁移:`app/db/models.py`(DastRunRow)、`versions/a3b8e2c1d5f9_*.py`
- 编排:`app/services/dast/runner.py`(新增)
- 引擎:`app/services/dast/nuclei.py`(matched-at → file_path)
- 端点:`app/api/routes/admin.py`(trigger + list + `_DAST_TASKS` 后台任务注册)
- 测试:`app/tests/services/dast/test_runner.py`(7)、`app/tests/api/test_admin_dast.py`(6)、更新 `test_nuclei.py` file_path 断言

## 验证方式

```bash
cd backend && pytest app/tests/services/dast/ app/tests/api/test_admin_dast.py \
  app/tests/db/test_migrations_match_models.py
# 全量 1202 passed,零回归
```

行为验证(部署后,需 nuclei 在镜像内):对已授权服务 `POST /admin/services/{name}/dast-scan` → 轮询 `dast-runs` 见 completed 行 + `findings_total`;`GET /admin/findings?engine=nuclei` 见落库 findings。未授权服务 → skipped 行带 reason。

## 未完成(下一轮)

- 重型 DAST 工具(ZAP 主动扫描 / sqlmap):docker.sock + 自建 DAST 镜像。
- 前端:dast-runs 历史面板、触发按钮。
