# GitLab 组地址一键导入项目(group-import)

> 位置:管理 API(`/api/admin`)——项目/服务注册环节,webhook 路由的上游配置来源。把"新建项目时逐个仓库手工注册 + 手动配 webhook"变成"填一个 GitLab 组地址,后端自动发现/落库/建 webhook"。
> 关联:[ADR-0019](../adr/0019-multi-project-isolation-boundary.md)(一个 repo 只属一个项目)、[FEAT-030](../changelog/FEAT-030-group-import.md)(变更日志)、[multi-project](multi-project.md)(项目/服务 DB 模型)。

## 需求背景

多项目上线后,新增一个项目要人工对每个仓库调 `POST /projects/{key}/services` 填 `repo_url/ref/language/...`,再逐个去 GitLab 配 webhook。像 `iam/middleground` 有 18 个仓库,纯手工且易漏——漏配 webhook 会造成"服务已注册却拉不到代码"(push 不触发扫描)。

本功能让控制台新建项目时只填一个 GitLab **组地址**,后端用 GitLab REST API 枚举组下所有仓库并落库为 service,同时自动建 webhook。全程确定性 API 编排,**不涉及 AI**。

## 数据结构 / 数据库设计

无新表、**无 DB schema 变更、无 Alembic 迁移**。复用既有 `projects` / `services` 表(见 [multi-project](multi-project.md))。

**载荷性不变量**:落库的 `ServiceRecordRow.repo_url` 取 GitLab 项目的 `http_url_to_repo`(`.git` HTTP clone URL)。webhook 入站在 `parser.py` 按 `project.git_http_url` 匹配 service,存错值(如 `web_url`)会导致事件匹配不到任何 service。

服务层数据类(`backend/app/services/gitlab/group_import.py`):

| 模型 | 字段 | 说明 |
|------|------|------|
| `DiscoveredRepo` | `project_id / path_with_namespace / name / repo_url / default_branch / archived / empty` | 一个组下仓库的归一化描述 |
| `WebhookResult` | `outcome(created/exists/failed/skipped) / detail` | 建 hook 结果 |

## 配置项

| 配置项 | 默认值 | 说明 |
|--------|--------|------|
| `SCANNER_PUBLIC_URL` | `None` | 本扫描器对 GitLab 可达的公网基址。建 hook 时 url = `{SCANNER_PUBLIC_URL}{API_PREFIX}/webhook`。未配则导入/同步仍注册 service 但**跳过建 webhook**(逐仓库 `webhook="skipped"`)。已同步 `.env.example` 与 `config_store._CATEGORY`(access 类,控制台可改) |

另:`GITLAB_ACCESS_TOKEN` 建 webhook 需 `api`(写)scope;discover/language 只需 `read_api`。token 缺失时 discover/sync 返回 503。

## 接口列表

| 方法 | 路径 | 参数 | 返回 | 鉴权 |
|------|------|------|------|------|
| POST | `/api/admin/projects/discover-group` | `{group_path, project_key?}` | `{group_path, total, items:[{repo_url, path, name, suggested_name/ref/language/service_type, status, archived, empty, conflict_project, selectable}]}` | `X-Admin-Token` |
| POST | `/api/admin/projects/import-group` | `{project_key, project_name?, created_by?, group_path, repos:[{project_id, repo_url, name, group_name, ref, language, framework, service_type, enabled}]}` | `{project(ProjectItem), created, skipped, items:[{repo_url, name, outcome, webhook, detail}]}` | `X-Admin-Token` |
| POST | `/api/admin/projects/{key}/sync-group` | `{group_path}` | `{project_key, added, skipped, conflicts, items:[{repo_url, name, status, webhook, detail}]}` | `X-Admin-Token` |

- **discover**(只读预览,不写库):枚举 → 按 repo_url 查归属判 `status`(优先级 `conflict-other-project > already-in-this-project > empty > archived > new`)→ 每仓库查主语言 → 给出 `suggested_*` 默认字段供弹框勾选。
- **import**(确认落库):`ensure_project` 幂等建项目 → 逐仓库镜像 `create_project_service` 校验(重名跳过、ADR-0019 跨项目 repo 冲突跳过报告,**不 409 整批**)、逐仓库 commit → 建成的 service 才 commit 后建 webhook → 末尾 `_reload_manifest` 一次。
- **sync-group**(已有项目重同步):重扫组,只对未注册仓库插入,已注册仓库重跑幂等 webhook(需新建缺失 hook→`supplemented`,已存在→`already-registered`),跨项目冲突只报告。

字段推断为**默认值**(不做名字启发/AI):`service_type="service"`、`framework=None`、`language=`GitLab `/languages` 主语言、`ref=`repo `default_branch`;`suggested_name` 用去组前缀后的子路径 `/`→`-` 保证跨子组唯一。这些字段后续用现有 `PUT /projects/{key}/services/{name}` 修改。

## 与其他模块 / 扫描引擎的交互

- **上游**:security-platform 控制台弹框调这三个接口(本仓库不含前端)。
- **GitLab REST**:新服务 `GitLabGroupClient` 走 `GITLAB_URL`+token(实时读 settings 单例,`config_store` 热覆盖),复用 `artifact_discovery` 的 httpx 写法(可注入 client、`PRIVATE-TOKEN` 头、`len(rows)<100` 分页)。
- **下游**:落库后 `_reload_manifest` 从 DB 重建 `app.state.manifest`,webhook 路由立即生效(靠 repo_url 精确匹配)。
- **失败降级**:token 缺失→503;坏组名/无权限→404;**webhook 建失败(如 token 无写 scope、`SCANNER_PUBLIC_URL` 未配)绝不中断导入**——service 照常落库,逐仓库标 `webhook=failed/skipped`;跨项目冲突/重名→跳过并在 `items` 报告,不影响批内其他仓库。

## 影响范围

- `backend/app/services/gitlab/group_import.py` —— 新增 `GitLabGroupClient` + 数据类/异常
- `backend/app/api/routes/admin.py` —— 新增三端点 + Pydantic 模型 + 复用型 helper(`_insert_service_row` / `_create_hook` / `_discover_status` 等);新增 `IntegrityError` / `AsyncSession` / `ensure_project` / group_import 导入
- `backend/app/api/deps.py` —— 新增 `get_gitlab_group_client` / `GroupClientDep`(测试注入点 `app.state.gitlab_http_client`)
- `backend/app/core/config.py` —— 新增 `SCANNER_PUBLIC_URL`;更新 token scope 注释
- `backend/app/services/config_store.py` —— `_CATEGORY` 加 `SCANNER_PUBLIC_URL`(access)
- `.env.example` —— 加 `SCANNER_PUBLIC_URL` + token scope 说明
- 测试:`backend/app/tests/services/gitlab/test_group_import.py`、`backend/app/tests/api/test_admin_group_import.py`

## 验证方式

```bash
cd backend && pytest app/tests/services/gitlab/test_group_import.py app/tests/api/test_admin_group_import.py -q
```

实际行为(只读路径已对真实 GitLab 验证):`GitLabGroupClient.list_group_projects("iam/middleground")` 返回 18 个仓库,`repo_url` 为 `.git` URL,`fetch_primary_language` 返回真实语言(Java/PLpgSQL/…),坏组名抛 `GroupNotFoundError`。

联调建议:配好 `SCANNER_PUBLIC_URL` + `api` scope token 后:
1. `POST /api/admin/projects/discover-group {"group_path":"iam/middleground"}` → 18 个仓库带 status/语言;
2. `POST /api/admin/projects/import-group`(选若干)→ 查 `services` 表有行、`items[].webhook`,去 GitLab 该仓库 Settings→Webhooks 确认 hook 建出;
3. `POST /projects/{key}/sync-group` → 已有仓库 `already-registered`、无重复插入。

## 修改记录

| 日期 | 变更 | 关联 changelog |
|------|------|----------------|
| 2026-07-16 | 初版:discover/import/sync 三端点 + 自动建 webhook + `SCANNER_PUBLIC_URL` | [FEAT-030](../changelog/FEAT-030-group-import.md) |
