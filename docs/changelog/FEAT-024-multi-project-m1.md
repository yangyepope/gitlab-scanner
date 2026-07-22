# 多项目支持 M1 —— 项目注册 + service 入库 + 运行时 manifest 从 DB 组装

- **编号:** FEAT-024
- **日期:** 2026-07-09
- **状态:** 已完成(M1;M2 数据隔离 / M3 每项目配置覆盖待续)
- **类型:** 新功能
- **关联:** 功能文档 [multi-project](../features/multi-project.md);复用 FEAT-008 热加载范式

## 需求背景

整套原本是**单项目**:一份 `MANIFEST_PATH` YAML = 全部 service,要接第二个项目只能替换 manifest。用户要求(优先级最高):**不删旧项目就能加新项目**。M1 交付这个核心能力,且对扫描主链路零语义改动。

## 技术实现

- **模型**:`ProjectRow`(`projects`:`key` 唯一 slug / `name` / `enabled`)、`ServiceRecordRow`(`services`:`project` / `group_name` / service 各字段;唯一 `(project,name)`;`language` JSON 存 str|list)。迁移 `e5f6a7b8c9d0` 建两表 + seed `default` 项目。
- **导入 + 组装**([project_store.py](../../backend/app/services/project_store.py)):启动时 `services` 表空且有 YAML manifest → 一次性导入到 `default`(幂等,非空即跳过,不覆盖控制台编辑);随后 **`app.state.manifest` 从 DB 组装**(enabled 项目的 service 按 `group_name` 聚成 `ServiceGroup`)。复用现有 `ServiceGroupManifest`,webhook/mapper/scan **不改一行**。
- **仅生产走 DB**:`create_app(manifest=...)` 显式注入(测试)时 `manifest_db_managed=False`,保留注入的 manifest,不做 DB 组装 → 测试零扰动。
- **热加载**:`app.state.reload_manifest()` 钩子在 projects/services 写操作后重建 manifest(db-managed 才生效)。
- **Service 模型**([models/service.py](../../backend/app/models/service.py))加可选 `project`/`group`,路由后可回溯服务所属项目。

## 数据结构 / 数据库设计

见上。`ChangeEvent.project_id`(GitLab 数字仓库 ID)与本功能的 `project`(项目 slug)不是一回事,命名已区分。

## 配置项

无新增 Settings。GitLab 凭据 / webhook secret / admin token 仍全局共享一套(用户定)。

## 接口列表(`/api/admin`,`X-Admin-Token`)

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/projects` | 列项目 + service_count |
| POST | `/projects` | 建项目;重名 409 |
| PUT | `/projects/{key}` | 改 name/enabled |
| DELETE | `/projects/{key}` | 删项目 + 其 service 定义;`default` 拒删(400) |
| GET | `/projects/{key}/services` | 列该项目 service |
| POST | `/projects/{key}/services` | 加 service;项目不存在 404、重名 409 |
| PUT | `/projects/{key}/services/{name}` | 改 service |
| DELETE | `/projects/{key}/services/{name}` | 删 service |

## 与其他模块的交互(含失败降级)

- 组装的 manifest 不跑 `validate_layout`(单个坏 service 不 brick 全局启动);跨项目 path 冲突留待 M2 考量。
- 启动导入/组装失败仅 log,回落 YAML/空 manifest。
- **注意**:M1 只做"服务定义"多项目化;findings/接口/知识等数据仍按裸 `service_name`(未加 `project` 列)—— 数据隔离是 M2。故当前多项目**同名 service 会共享数据**,M2 前建议各项目 service 名不重。

## 影响范围 / 验证方式

- 改动:`models.py`、迁移、`project_store.py`(新)、`main.py`(lifespan + reload 钩子 + db_managed 标志)、`models/service.py`、`admin.py`(8 端点)、`db/__init__.py`。
- 测试:`test_admin_projects.py`(CRUD + manifest 重建路由新项目 + default 拒删 + 级联删)、`test_project_store.py`(导入幂等 + 组装 + 禁用项目排除);全量 **1051 passed**。
- 端到端见部署验证。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-09 | 新建:项目注册 + service 入库 + 从 DB 组装 manifest(M1) | FEAT-024 |
