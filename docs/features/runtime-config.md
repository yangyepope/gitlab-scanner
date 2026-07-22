# 运行时可配置(runtime-config)

> 位置:横切 API(`/admin/config`)+ 启动装配(`main.py` lifespan)+ 配置单例(`core/config.py`)。
> 关联:[FEAT-008](../changelog/FEAT-008-runtime-config.md)、[DISC-003](../changelog/DISC-003-optimization-assessment.md)(P1)。

## 需求背景

内部管理控制台需在不改 `.env`、不重启容器的前提下读/改 scanner 配置(GitLab token、引擎
开关、AI 模型、超时、资源上限…)。详见 [FEAT-008](../changelog/FEAT-008-runtime-config.md)。

## 数据结构 / 数据库设计

| 表 / 模型 | 字段 | 类型 | 说明 |
|-----------|------|------|------|
| `app_config`(`AppConfigRow`) | `key` | str PK | 对应 `Settings` 字段名 |
| | `value` | JSON | 覆盖值(兼容 list/bool/int/str/None) |
| | `updated_at` | datetime | 最后修改时间 |
| | `updated_by` | str? | 平台传入的操作者标识 |

稀疏存储:只存被覆盖的 key,缺省回落 env/.env → Settings 默认。
迁移:`backend/app/db/migrations/versions/d4a9c2f1e7b8_add_app_config_and_scan_engine_runs.py`。

## 配置项

无新增 `Settings` 字段。本功能让**既有** Settings 字段可经平台运行时覆盖;`.env.example` 无变更。
可配置白名单 + 分类见 `app/services/config_store.py` 的 `_CATEGORY`(access / engines / ai /
resources / infra),`_RESTART_KEYS` 标记需重启才完全生效的字段。

## 接口列表

| 方法 | 路径 | 参数 | 返回 | 鉴权 |
|------|------|------|------|------|
| GET | `/api/admin/config` | — | `{items:[{key,category,value,is_overridden,requires_restart,type}]}` | X-Admin-Token |
| PUT | `/api/admin/config` | `{updates:{key:value},updated_by?}` | `{updated:[...],requires_restart:[...]}` | X-Admin-Token |
| DELETE | `/api/admin/config/{key}` | — | 204 / 404 | X-Admin-Token |

内部函数契约(`config_store.py`):`_coerce`(pydantic 校验)、`apply_to_settings`、
`load_overrides`、`apply_startup_overrides`、`set_overrides`(all-or-nothing)、`delete_override`、
`describe`。

## 与其他模块 / 扫描引擎的交互

- **启动**:`main.py` `_lifespan` → `apply_startup_overrides` 在首次扫描前把 DB 覆盖推到 `settings`。
- **PUT/DELETE 后**:route 调 `app.state.invalidate_scanner()` 清空 `main.py` 的 `_real` box,
  下次扫描 `RealScanner._build_default_engines` 重建引擎读新 `settings`。per-request/per-scan
  读取的字段(admin token、review flags)无需重建即生效。
- **失败降级**:启动加载 DB 出错(如表未迁移)→ 记 exception 后继续用 env 值;PUT 校验失败/
  未知 key → 400 且不写库(all-or-nothing);DELETE 无该覆盖 → 404。

## 影响范围

- `backend/app/db/models.py`(`AppConfigRow`)、`backend/app/services/config_store.py`(新)
- `backend/app/main.py`(`_build_default_scanner` 返回 invalidate、`_lifespan`)
- `backend/app/api/routes/admin.py`(3 个接口)
- 迁移:`backend/app/db/migrations/versions/d4a9c2f1e7b8_*.py`
- 测试:`backend/app/tests/services/test_config_store.py`、`backend/app/tests/api/test_admin_config_cost.py`

## 验证方式

```bash
cd backend && pytest app/tests/services/test_config_store.py app/tests/api/test_admin_config_cost.py
```

手动:`curl -X PUT /api/admin/config -H 'X-Admin-Token: …' -d '{"updates":{"AI_ENGINE_VERIFY":true}}'`
→ `curl GET /api/admin/config` 看 value / is_overridden 变化。

## 修改记录

| 日期 | 变更 | 关联 changelog |
|------|------|----------------|
| 2026-07-07 | `resources` 白名单纳入 `MAX_CONCURRENT_SCANS`(跨服务并发上限,新 Settings 字段);闸门实现见 [scan-concurrency](scan-concurrency.md) | [FEAT-014](../changelog/FEAT-014-max-concurrent-scans.md) |
| 2026-07-04 | 补 `SEMGREP_BINARY`/`TRIVY_BINARY` 为 Settings 字段并纳入 infra 白名单(此前是引擎构造器里的硬编码字面量,平台改不到) | [FEAT-008](../changelog/FEAT-008-runtime-config.md) |
| 2026-07-03 | 初版 | [FEAT-008](../changelog/FEAT-008-runtime-config.md) |
