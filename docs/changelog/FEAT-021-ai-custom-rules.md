# AI 自定义规则(DB 化 + 热加载)—— 阶段 B2

- **编号:** FEAT-021
- **日期:** 2026-07-08
- **状态:** 已完成(阶段 B2)
- **类型:** 新功能
- **关联:** 承接 [FEAT-020](FEAT-020-ai-rules-skills-browse.md)(B1 只读浏览);功能文档 [ai-rules-and-skills](../features/ai-rules-and-skills.md)

## 需求背景

B1 让内置规则库(master_rules 2038 + ASVS 345)可见但只读。本阶段让控制台能**新增自己的参考规则**并**热加载**进扫描:自定义规则并进同一 `RulesRegistry`,既出现在 `/ai/rules`(`source=custom`),又能按其 CWE/OWASP/ASVS 映射被 category 的 `_get_rules_block` 注入到 AI 提示词。

## 技术难点与解法

`RuleSource.iter_rules()` 是**同步**的,而自定义规则在**异步 DB**里。解法(仿 config_store 往单例推的套路):**内存快照 + DbRuleSource 读快照**——
- `rules/custom_store.py`:进程级 `_SNAPSHOT: list[RuleRecord]`;`refresh_custom_rules(session)`(async)从 DB 重载 enabled 行进快照;`DbRuleSource.iter_rules()`(sync)返回快照。
- `build_default_registry()` 注册 `DbRuleSource()`。
- 启动 lifespan 刷新一次;每次写操作后 `refresh_custom_rules` + 清 admin 只读 registry 缓存 + `_invalidate_scanner`(扫描器 registry 重建)→ 两处都读到新快照。

## 数据结构 / 数据库设计

新表 `ai_custom_rules`([`AiCustomRuleRow`](../../backend/app/db/models.py)):`rule_id`(唯一,操作者自取)、`enabled`、`title`、`description`(Text)、`license`、`cwes/owasp_refs/asvs_refs/languages`(JSON)、`severity`、`level`、`source_url`、`updated_at/by`。
迁移:`c3d4e5f6a7b8_add_ai_custom_rules.py`(只建空表;空表=无自定义规则=行为不变)。

## 配置项

无。

## 接口列表(`/api/admin`,`X-Admin-Token`)

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/ai/custom-rules?enabled=` | 列出自定义规则(含禁用) |
| GET | `/ai/custom-rules/{rule_id}` | 详情(含 description);404 |
| POST | `/ai/custom-rules` | 新增;重名 409 |
| PUT | `/ai/custom-rules/{rule_id}` | 部分更新(含启停);404 |
| DELETE | `/ai/custom-rules/{rule_id}` | 删除;404 |

写操作后:自定义规则即时并入 `GET /ai/rules?source=custom` 与 category 注入(下次扫描)。

## 与其他模块的交互(含失败降级)

- **registry**:`DbRuleSource` 作为第三个 source 注册;`all_rules()`/`find_relevant` 天然含自定义规则。
- **热加载**:写→刷新快照+清缓存+invalidate;禁用/删除→快照剔除(仅 enabled 进快照)。
- **降级**:启动刷新失败仅 log(快照空=无自定义规则);快照为空时 `DbRuleSource.iter_rules()` 返回 `[]`,注册无副作用。

## 影响范围 / 验证方式

- 改动:`models.py`、新迁移、`rules/custom_store.py`(新)、`rules/__init__.py`(注册 + 导出)、`main.py`(启动刷新)、`admin.py`(5 端点 + 写后刷新)、`db/__init__.py`(导出)。
- 测试:`test_admin_custom_rules.py`(建/重名/**热并入 corpus**/**按 CWE 可查**/禁用剔除/删除)+ 迁移 tripwire;全量 **1036 passed**。
- 端到端见部署验证。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-08 | 新建:ai_custom_rules 表 + DbRuleSource 快照桥接 + CRUD + 热加载(B2) | FEAT-021 |
