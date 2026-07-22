# AI Hunt Category 可编辑(后端 API + DB 化 + 热加载)—— 阶段 A

- **编号:** FEAT-017
- **日期:** 2026-07-08
- **状态:** 已完成(阶段 A;C/D/B 待续)
- **类型:** 新功能
- **关联:** 功能文档 [ai-hunt-categories](../features/ai-hunt-categories.md);复用 FEAT-008 热加载范式

## 需求背景

AI 扫描的"知识面"过去焊死在代码/磁盘里、前端看不见也改不了。本阶段把用户最想调的一块 —— **AI 扫描 category(OWASP 猎取类别 + 其 system/user 提示词 + 选 skill 元数据 + 参考规则映射)** —— 从 Python 常量([categories.py](../../backend/app/services/engines/ai/categories.py))搬成 DB 表,让「流量大师」控制台可读、可增删改、可启停,改动**下次扫描即生效、不重启**。前端由控制台团队对接,本仓库只交付后端。

（总体规划见方案:四块 A=category / C=知识摄取+分类 / D=项目理解 / B=rules·skills;本篇是 A。)

## 数据结构 / 数据库设计

新表 `ai_hunt_categories`([models.py `AiHuntCategoryRow`](../../backend/app/db/models.py)):
`name`(唯一)、`enabled`、`is_llm_category`(区分 OWASP LLM Top-10 集,仅在检测到代码用 LLM 时追加)、`system_prompt`/`user_prompt_template`(Text,存**最终装配串**,`__TECH_STACK__` 仍在扫描时替换)、`prompt_version`、选 skill 元数据 5 列(`skill_subdomains/mitre_attack_techniques/nist_csf_subcategories/d3fend_techniques/skill_keywords`,JSON)、参考规则映射 3 列(`owasp_refs/cwes/asvs_chapters`,JSON,即原 `rules.registry.CATEGORY_TO_QUERIES`)、`source`(`builtin|custom`)、`sort_order`、`updated_at/by`。

迁移:`backend/app/db/migrations/versions/a1b2c3d4e5f6_add_ai_hunt_categories.py`(只建空表)。builtin 默认类别在**启动时**由 `seed_builtin_categories()` 幂等按名 seed(不覆盖人工编辑),空表时引擎回落代码常量 → **上线首日行为逐字不变**。

## 配置项

无新增 Settings / 环境变量(故 `.env` / `.env.example` 无改动)。

## 接口列表(均在 `/api/admin/ai/categories`,`X-Admin-Token` 鉴权)

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/ai/categories?enabled=&source=` | 列出(可按启用/来源过滤),返回摘要项 |
| GET | `/ai/categories/{name}` | 详情(含完整 prompt / 元数据 / 映射) |
| POST | `/ai/categories` | 新增自定义类别(`source=custom`),重名 409 |
| PUT | `/ai/categories/{name}` | 部分更新(prompt/启停/元数据/映射);builtin 可编辑可禁用不可改名 |
| DELETE | `/ai/categories/{name}` | 删除自定义;builtin 返回 400(只能禁用) |

## 与其他模块的交互(含失败降级)

- **AIEngine**([engine.py](../../backend/app/services/engines/ai/engine.py)):`scan()` 未显式传 `categories` 时,每扫描经 `category_store.load_hunt_categories(session)` 从 DB 读 `(base, llm)`;显式传参(测试)则原样使用。**空表回落** `DEFAULT_CATEGORIES`/`OWASP_LLM_TOP10`。
- **规则映射生效**:`HuntCategory` 新增 `owasp_refs/cwes/asvs_chapters` 字段;`_get_rules_block` 优先用类别自带映射(`registry.find_relevant(...)`),无则回落按名查 `CATEGORY_TO_QUERIES`(`find_relevant_to_category`)—— 行为不变,但 DB 映射可编辑。
- **热加载**:因 `RealScanner` 单例缓存 AIEngine(其 `_rules_block_cache`/`_methodology_cache` 跨扫描存活),写操作调 `_invalidate_scanner(request)` 让下次扫描重建引擎、清缓存、读新数据(同 FEAT-008)。
- **失败降级**:启动 seed 失败只 log,引擎回落代码常量;DB 读失败沿用现有引擎异常隔离。

## 影响范围 / 验证方式

- 改动文件:`models.py`、`db/__init__.py`、新迁移、`categories.py`(加 3 字段)、新 `category_store.py`、`engine.py`(scan/构造/`_get_rules_block`)、`rules/registry.py`(拆出 `find_relevant`)、`main.py`(启动 seed)、`admin.py`(CRUD)。
- 测试:`app/tests/services/engines/ai/test_category_store.py`(空表回落/seed 幂等保留编辑/禁用排除/映射 seed)、`app/tests/api/test_admin_ai_categories.py`(CRUD/鉴权/builtin 删除拒绝);`test_migrations_match_models.py` 迁移史 tripwire。全量 `pytest` 1014 passed。
- 端到端(实例已实测):迁移建表 + 启动 seed 22;`GET` 列出 22、详情含 3473 字 prompt + 映射;`PUT` 禁用一类 → enabled 计数 21 → 还原。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-08 | 新建:ai_hunt_categories 表 + 启动 seed + 空表回落 + CRUD API + 引擎每扫描读 DB(热加载) | FEAT-017 阶段 A |
