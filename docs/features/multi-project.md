# 多项目支持

> 原本整套是单项目(一份 `MANIFEST_PATH` YAML = 全部 service)。本功能引入 **project(项目)** 维度,让控制台**不删旧项目就能加新项目**。分三阶段:M1 项目注册 + service 入库(FEAT-024);M2 数据隔离(findings/接口/知识按项目,FEAT-025);M3 每项目扫描配置覆盖(FEAT-027)。均已上线。
> 关联:[FEAT-024](../changelog/FEAT-024-multi-project-m1.md)(M1)。已定:GitLab 凭据/webhook/admin token 全局共享;**无 default 项目**——每个 manifest 组 = 一个项目,存量按组名归属(FEAT-026)。

## 需求背景

单项目下接第二个项目只能替换 manifest YAML,会丢旧项目。需要多项目并存、控制台增删。

## 数据结构 / 数据库设计(M1)

| 表 | 说明 |
|---|---|
| `projects`(`ProjectRow`) | `key`(唯一 slug,如 `default`)/ `name` / `enabled` / `created_at,by` |
| `services`(`ServiceRecordRow`) | `project` / `group_name` / service 各字段(`repo_url/ref/path_in_repo/language(JSON str\|list)/framework/service_type/internal_url`)/ `enabled`;唯一 `(project,name)` |
| `project_config`(`ProjectConfigRow`) | 稀疏:一行 = 某项目对某 scan-config key 的覆盖(`(project,key)` 唯一);仅 `PER_PROJECT_KEYS` 可写(FEAT-027) |

迁移 `e5f6a7b8c9d0` 建两表 + seed `default`。`project` 是项目 slug,**≠** `ChangeEvent.project_id`(GitLab 数字仓库 ID)。

**运行时 manifest 数据源从 YAML 变 DB**:启动 `services` 表空且有 YAML → 一次性导入(**每个 manifest 组建一个项目,key=组名;无 default**,FEAT-026);运行时 `app.state.manifest` 由 [project_store.build_manifest_from_db](../../backend/app/services/project_store.py) 从 enabled 项目的 service 按 `group_name` 组装成 `ServiceGroupManifest` —— webhook/mapper/scan 消费不变。仅生产(未注入 manifest)走 DB;测试注入 manifest 保持不变。

## 配置项

无新增。GitLab/webhook/admin token 全局共享一套。

## 接口列表(`/api/admin`,`X-Admin-Token`)

`GET/POST /projects`、`PUT/DELETE /projects/{key}`、`GET/POST /projects/{key}/services`、`PUT/DELETE /projects/{key}/services/{name}`。写后经 `app.state.reload_manifest()` 重建运行时 manifest(db-managed 才生效)。

**每项目扫描配置(FEAT-027)**:`GET /projects/{key}/config`(列 `AI_ENGINE_VERIFY` / `AI_ENGINE_VERIFY_SEVERITIES` / `AI_ENGINE_CONCURRENCY` 三键的全局默认 + 本项目有效值 + 是否覆盖)、`PUT /projects/{key}/config`(批量覆盖,全有或全无;非可覆盖键 400)、`DELETE /projects/{key}/config/{config_key}`(回落全局)。无需重建 scanner —— AI 引擎扫描时按目标项目解析。category/规则/skills/模型保持全局。

## 与其他模块的交互(含失败降级)

- 组装的 manifest 不跑 `validate_layout`(坏 service 不 brick 启动)。
- 启动导入/组装失败仅 log,回落 YAML/空。
- **数据隔离(M2 已完成,FEAT-025)**:`project` 落到 findings/接口/知识/scan_runs 等 10 张表,写读链路全程透传,跨服务 Feign 解析限同项目 → 两个项目同名服务**不再串数据**。`findings.dedup_key` 并入 project 段。

## 影响范围 / 验证方式

- 改动见 [FEAT-024](../changelog/FEAT-024-multi-project-m1.md)。
- `cd backend && pytest app/tests/api/test_admin_projects.py app/tests/services/test_project_store.py`;全量 1051 passed。
- 端到端:`POST /admin/projects` 建 proj-b → 加 service → `GET /admin/projects` 见两项目 → manifest 重建后路由到 proj-b、default 不受影响。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-09 | 新建 M1:项目注册 + service 入库 + 从 DB 组装 manifest | FEAT-024 |
| 2026-07-09 | M2 数据隔离:`project` 落 10 张 service 域表 + 写读链路透传 + 跨服务解析限同项目 + `findings.dedup_key` 并入 project;`?project=` 过滤 | FEAT-025 |
| 2026-07-09 | 废除 default 项目:每个 manifest 组 = 一个项目(key=组名),存量数据按组名一次性迁移(`default`→`aigs-middleground`) | FEAT-026 |
| 2026-07-10 | M3 每项目扫描配置:`project_config` 表 + `verify`/`severities`/`concurrency` 项目可覆盖(引擎扫描时解析)+ `/projects/{key}/config` CRUD;规则/模型保持全局 | FEAT-027 |
