# 源码缓存管理(查看/删除已拉取代码 hash + 重扫)

- **编号:** FEAT-012
- **日期:** 2026-07-06
- **状态:** 已完成
- **类型:** 新功能

## 需求背景

前端需展示每个服务已拉取缓存的代码 hash,允许手动删除某个再触发重拉+重扫(清陈旧缓存 / 强制刷新)。功能设计见 [docs/features/source-cache.md](../features/source-cache.md)。

## 技术实现

- `source.py`:`repo_cache_hash`(缓存路径 keying 单一来源)+ `cached_shas(repo_url)` / `evict_cached_sha(repo_url, sha)`(FS 操作,调用方 `asyncio.to_thread`)。
- `scan_resume.py`:`purge_run_data(service, sha)` 删该 sha 的 `ai_plan_runs`/`interface_risk_runs`/`scan_runs`(scan_engine_runs 级联),**保留 findings**。
- `admin.py`:`GET /api/admin/services/{name}/source-cache`(list) + `DELETE .../source-cache/{sha}`(evict + purge),`ManifestDep` 取 repo_url。
- 删除后重拉需 `GITLAB_ACCESS_TOKEN` 才能解析 project_id(否则 archive 404),已在 docstring/前端标注。

## 验证方式

```bash
cd backend && pytest app/tests/services/test_source_cache.py app/tests/api/test_admin.py
```
- 全量 975 passed;活体平台代理列出 aam-parent 缓存 sha `23b50586`。
