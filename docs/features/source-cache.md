# 源码缓存管理(查看 / 删除已拉取的代码 hash + 重扫)

- **编号:** FEAT-012
- **日期:** 2026-07-06
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** 跨仓库(security-platform FEAT-005 前端);复用 scan_resume 续跑表

## 需求背景

平台需要展示每个服务**已拉取到本地缓存的代码 hash**(源码 checkout),并允许运维**手动删除**某个,再触发**重新拉取 + 重扫**——用于清理陈旧/损坏缓存或强制刷新。

## 数据结构 / 数据库设计

无新表、无迁移。数据源是**文件系统缓存**:`<CACHE_DIR>/repos/<sha1(repo_url)>/<sha>/`(SourceProvider 布局)。删除时清理 DB 续跑标记(现有表 `ai_plan_runs`/`interface_risk_runs`/`scan_runs`)。

## 配置项

无新增(复用 `CACHE_DIR`)。

## 接口列表

| 方法 | 路径 | 参数 | 返回 | 鉴权 |
|------|------|------|------|------|
| GET | `/api/admin/services/{name}/source-cache` | path: name | `list[SourceCacheItem]` | `X-Admin-Token` |
| DELETE | `/api/admin/services/{name}/source-cache/{sha}` | path: name, sha | `EvictCacheResponse` | `X-Admin-Token` |

- `SourceCacheItem`:`sha` / `ready`(有 .ready sentinel)/ `pulled_at`(目录 mtime)/ `size_bytes` / `is_last_scanned`(是否最近一次 scan_run 所用)。404:service 不在 manifest。
- `EvictCacheResponse`:`sha` / `cache_deleted`(是否删到目录)/ `cleared`{ai_plan_runs, interface_risk_runs, scan_runs}。

内部函数:`source.cached_shas(repo_url)` / `source.evict_cached_sha(repo_url, sha)`(FS,`asyncio.to_thread` 包);`source.repo_cache_hash`(缓存路径 keying 单一来源,`SourceProvider._repo_hash` 委托它);`scan_resume.purge_run_data(service, sha)`(清续跑标记,**不删 findings**)。

## 与其他模块的交互

- GET 需 `ManifestDep` 拿 `repo_url` → 算缓存 bucket;FS 遍历走 `to_thread` 不阻塞事件循环。
- DELETE = `evict_cached_sha`(rmtree checkout + .tmp 残留)+ `purge_run_data`(删该 sha 的 ai_plan_runs/interface_risk_runs/scan_runs,scan_engine_runs 经 FK 级联)。findings 保留(重扫 dedup 更新)。
- **失败降级 / 前置条件**:删除后"重拉"需 scanner 能解析 project_id → 必须配 `GITLAB_ACCESS_TOKEN`,否则删掉的 sha 无法重拉(archive 404)。已在接口 docstring 与前端提示标注。

## 影响范围

- `backend/app/services/source.py`(`repo_cache_hash` / `cached_shas` / `evict_cached_sha`;`_repo_hash` 改为委托)
- `backend/app/services/scan_resume.py`(`purge_run_data`)
- `backend/app/api/routes/admin.py`(2 个路由 + 模型 + `_lookup_service`)
- 测试:`backend/app/tests/services/test_source_cache.py`、`backend/app/tests/api/test_admin.py`

## 验证方式

```bash
cd backend && pytest app/tests/services/test_source_cache.py app/tests/api/test_admin.py
```
- 单测:`cached_shas` 列出 ready/size、`evict_cached_sha` 只删指定 sha、`purge_run_data` 清续跑标记但保留 findings;端点 GET 列出 + DELETE 逐出。
- 全量 975 passed。
- 活体:平台代理 `GET /api/v1/security/services/aam-parent/source-cache` 返回缓存 sha `23b50586`(ready/size/is_last_scanned)。

## 修改记录

| 日期 | 变更 | 关联 changelog |
|------|------|----------------|
| 2026-07-06 | 初版:源码缓存 list/evict 接口 + purge 续跑标记 | FEAT-012 |
