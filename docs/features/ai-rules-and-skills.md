# AI 规则库 + 方法论 skills 浏览 + 自定义规则

> AI 扫描的 category 背后挂着一套**参考规则库**(注入 prompt)和**方法论 skills**。本功能把它们对前端开放:内置规则/skills **只读浏览**(B1),自定义规则 **DB 化增删改 + 热加载**(B2)。
> 关联:[FEAT-020](../changelog/FEAT-020-ai-rules-skills-browse.md)(B1)、[FEAT-021](../changelog/FEAT-021-ai-custom-rules.md)(B2)、[ai-hunt-categories](ai-hunt-categories.md)。

## 需求背景

控制台原先只见 22 个 category,误以为"规则好少"。实际规则库 = `master_rules.json` **2038** 条(Semgrep+CodeQL 元数据)+ **ASVS** 345 条 + **159** 个方法论 skill,全在磁盘无 API。需要:① 浏览/搜索这套语料;② 能加自定义规则并生效。

## 数据结构 / 数据库设计

- **B1 只读**:无表。规则来自 `RulesRegistry`(`build_default_registry()` 载 master_rules + ASVS),skills 来自 `default_skill_loader().skills`。
- **B2 自定义**:新表 `ai_custom_rules`([`AiCustomRuleRow`](../../backend/app/db/models.py)):`rule_id`唯一 / `enabled` / `title` / `description` / `license` / `cwes,owasp_refs,asvs_refs,languages` JSON / `severity` / `level` / `source_url` / `updated_at,by`。迁移 `c3d4e5f6a7b8`。

**同步/异步桥接**:`RuleSource.iter_rules()` 同步、DB 异步 → `rules/custom_store.py` 用进程级 `_SNAPSHOT` + `DbRuleSource`(读快照);`refresh_custom_rules(session)` 在启动 / 每次写后刷新。

## 配置项

无。

## 接口列表(`/api/admin`,`X-Admin-Token`)

**只读浏览(B1)**
| 方法 | 路径 | 参数 |
|---|---|---|
| GET | `/ai/rules` | `q,source,cwe,owasp,asvs,language,limit,offset` → `{total,items[RuleItem]}` |
| GET | `/ai/rules/{source}/{rule_id:path}` | → `RuleDetail`(含 description/license) |
| GET | `/ai/skills` | `q,subdomain,tag,limit,offset` → `{total,items[SkillItem]}` |
| GET | `/ai/skills/{skill_id}` | → `SkillDetail`(含 body) |

**自定义规则(B2)**
| 方法 | 路径 |
|---|---|
| GET | `/ai/custom-rules?enabled=` |
| GET/POST | `/ai/custom-rules` · `/ai/custom-rules/{rule_id}` |
| PUT/DELETE | `/ai/custom-rules/{rule_id}` |

自定义规则并入 `/ai/rules?source=custom`,并按 CWE/OWASP/ASVS 映射被 category 注入。

## 与其他模块的交互(含失败降级)

- 每个 category 经 `owasp_refs/cwes/asvs_chapters` 从规则库挑规则注入 prompt(`_get_rules_block` ≤30/类),按 `skill_subdomains` 选 skill。
- 自定义规则热加载:写→`refresh_custom_rules`+清 admin 只读 registry 缓存+`_invalidate_scanner`;仅 enabled 进快照。
- 降级:启动刷新失败仅 log(快照空);`rule_id` 含斜杠用 `{rule_id:path}`。

## 影响范围 / 验证方式

- 影响文件见 [FEAT-020](../changelog/FEAT-020-ai-rules-skills-browse.md) / [FEAT-021](../changelog/FEAT-021-ai-custom-rules.md)。
- `cd backend && pytest app/tests/api/test_admin_ai_rules_skills.py app/tests/api/test_admin_custom_rules.py`;全量 1036 passed。
- 端到端(实例):`/ai/rules` total=2383、`cwe=CWE-89`→83、`/ai/skills` total=159;POST 自定义规则 → `/ai/rules?source=custom` 与 `?cwe=` 即见。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-08 | 新建:rules/skills 只读浏览(B1) | FEAT-020 |
| 2026-07-08 | 新增:自定义规则 DB 化 + 快照桥接 + CRUD + 热加载(B2) | FEAT-021 |
