# AI Hunt Category(可编辑的 AI 扫描类别)

> AI 扫描以 **HuntCategory** 为单位组织:每个 category 是一类安全猎取主题(OWASP API01… / crypto_misuse / OWASP LLM Top-10…),携带 system/user 提示词、选 skill 的元数据、以及参考规则映射。AIEngine 对「每个接口 × 每个 category」生成一个扫描 plan。
> 本功能(FEAT-017 阶段 A)把 category 从代码常量搬成 **DB 表**,让前端可读/可增删改/可启停,改动**下次扫描即生效、不重启**。
> 关联:[FEAT-017](../changelog/FEAT-017-editable-ai-hunt-categories.md);热加载范式复用 [FEAT-008 runtime-config](runtime-config.md)。

## 需求背景

过去 category 是 [categories.py](../../backend/app/services/engines/ai/categories.py) 的 Python 常量(`DEFAULT_CATEGORIES` 12 + `OWASP_LLM_TOP10` 10),前端完全看不见、改 prompt 要改代码重部署。安全工程师需要在控制台直接调 prompt、启停某类、加自定义类别。

## 数据结构 / 数据库设计

表 `ai_hunt_categories` —— [`AiHuntCategoryRow`](../../backend/app/db/models.py)。

| 列 | 类型 | 说明 |
|---|---|---|
| `id` | int PK | |
| `name` | str 唯一 | 稳定 snake_case id(dedup / plan 键) |
| `enabled` | bool | 关闭则不参与扫描;载入时按此过滤 |
| `is_llm_category` | bool | true=OWASP LLM 集,仅在 `detect_llm_usage` 命中时追加 |
| `system_prompt` / `user_prompt_template` | Text | **最终装配串**;`__TECH_STACK__` 哨兵在扫描时按服务技术栈替换 |
| `prompt_version` | str | 续跑/裁决版本轴 |
| `skill_subdomains` / `mitre_attack_techniques` / `nist_csf_subcategories` / `d3fend_techniques` / `skill_keywords` | JSON | DiskSkillLoader 选方法论 skill 的打分维度 |
| `owasp_refs` / `cwes` / `asvs_chapters` | JSON | 参考规则映射(原 `rules.registry.CATEGORY_TO_QUERIES`) |
| `source` | str | `builtin`(种子)/ `custom`(人工新增) |
| `sort_order` | int | 列表排序 |
| `updated_at` / `updated_by` | | 审计 |

- **迁移**:`backend/app/db/migrations/versions/a1b2c3d4e5f6_add_ai_hunt_categories.py`(只建空表)。
- **种子**:启动时 [`seed_builtin_categories()`](../../backend/app/services/engines/ai/category_store.py) 幂等**按名**插入 22 个 builtin(已存在的行不动 → 保留人工编辑);seed 失败仅 log。
- **空表回落**:`load_hunt_categories()` 在表为空时返回代码常量 → 新装/测试库、或 seed 未跑时行为与旧版一致。

## 配置项

无新增 Settings / 环境变量。

## 接口列表

均挂 `/api/admin/ai/categories`,路由级 `X-Admin-Token` 鉴权;实现见 [admin.py](../../backend/app/api/routes/admin.py)。

| 方法 | 路径 | 参数 / Body | 返回 |
|---|---|---|---|
| GET | `/ai/categories` | `?enabled=&source=` | `{total, items[HuntCategoryItem]}` |
| GET | `/ai/categories/{name}` | — | `HuntCategoryDetail`(含 prompt/元数据/映射);404 |
| POST | `/ai/categories` | `HuntCategoryCreateRequest` | 201 `HuntCategoryDetail`;重名 409 |
| PUT | `/ai/categories/{name}` | `HuntCategoryUpdateRequest`(部分) | `HuntCategoryDetail`;404 |
| DELETE | `/ai/categories/{name}` | — | 204;builtin→400,不存在→404 |

## 与其他模块 / 扫描引擎的交互(含失败降级)

- **AIEngine**([engine.py](../../backend/app/services/engines/ai/engine.py)):构造不再默认 `DEFAULT_CATEGORIES`;`self._categories=None` 时 `scan()` 每次经 `load_hunt_categories(session)` 从 DB 读 `(base, llm)`,再按 `detect_llm_usage` 追加 llm 集。显式传 `categories=`(测试)绕过 DB。
- **rules 注册表**([registry.py](../../backend/app/services/rules/registry.py)):新增 `find_relevant(owasp,cwes,asvs_chapters,…)`;`_get_rules_block` 优先用 category 自带映射,无则回落 `find_relevant_to_category(name)`(读 `CATEGORY_TO_QUERIES`)。
- **热加载**:写操作调 `_invalidate_scanner` 让 `RealScanner` 单例重建(清 AIEngine 的 rules/methodology 缓存)。**降级**:invalidate 钩子缺失(测试 stub)时为 no-op。
- **不影响**:纯记录不阻断;引擎接口契约不变;其他引擎(semgrep/trivy…)无关。

## 影响范围 / 验证方式

- 影响文件见 [FEAT-017](../changelog/FEAT-017-editable-ai-hunt-categories.md)。
- `cd backend && pytest app/tests/services/engines/ai/test_category_store.py app/tests/api/test_admin_ai_categories.py app/tests/db/test_migrations_match_models.py`;全量 1014 passed。
- 端到端(已在实例实测):启动 seed 22 → `GET` 列 22 → `PUT` 禁用一类→enabled 21→还原。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-08 | 新建功能:category DB 化 + CRUD + 热加载(阶段 A) | FEAT-017 |
