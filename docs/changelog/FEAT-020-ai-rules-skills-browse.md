# AI 规则库 + 方法论 skills 只读浏览(后端 API)—— 阶段 B1

- **编号:** FEAT-020
- **日期:** 2026-07-08
- **状态:** 已完成(阶段 B1;B2 自定义规则待续)
- **类型:** 新功能
- **关联:** 同批 [FEAT-017](FEAT-017-editable-ai-hunt-categories.md)(category)、[FEAT-018](FEAT-018-knowledge-classification-crud.md)(知识)

## 需求背景

控制台此前只能看到 22 个 **category**,容易误以为"规则才 22 条、好少"。实际 AI 扫描背后的**参考规则语料库**远大于此:`master_rules.json` **2038 条**(Semgrep+CodeQL 规则元数据合并)+ **OWASP ASVS v5** 345 条 / 17 章,外加 **159 个方法论 skill**(AgentSkills)。这些过去**只在磁盘、无任何 API**,前端看不见。本阶段把它们**只读暴露**(列表 + 详情 + 搜索/过滤),让控制台能浏览"category 到底在用哪些规则/方法论"。自定义规则的增删(DB 化)是 **B2**。

## 数据结构 / 数据库设计

**无新表、无迁移。** 纯读:规则来自现有 `RulesRegistry`([rules/](../../backend/app/services/rules/),`build_default_registry()` 加载 master_rules + ASVS),skills 来自 `default_skill_loader().skills`([skills.py](../../backend/app/services/engines/ai/skills.py))。API 侧用一个进程内缓存的只读 registry(`_get_rules_registry()`)避免每请求重读文件。

## 配置项

无。

## 接口列表(`/api/admin`,`X-Admin-Token`)

| 方法 | 路径 | 参数 | 返回 |
|---|---|---|---|
| GET | `/ai/rules` | `q, source, cwe, owasp, asvs, language, limit(≤200), offset` | `{total, limit, offset, items[RuleItem]}` |
| GET | `/ai/rules/{source}/{rule_id:path}` | — | `RuleDetail`(含 description/license);404 |
| GET | `/ai/skills` | `q, subdomain, tag, limit(≤200), offset` | `{total, limit, offset, items[SkillItem]}` |
| GET | `/ai/skills/{skill_id}` | — | `SkillDetail`(含 body);404 |

- `RuleItem`:`source`(master_rules|asvs|custom)、`rule_id`、`title`、`severity`、`level`、`cwes[]`、`owasp_refs[]`、`asvs_refs[]`、`languages[]`、`source_url`。`RuleDetail` 加 `description`、`license`。
- `SkillItem`:`skill_id`、`name`、`summary`、`subdomain`、`tags[]`、`mitre_attack[]`、`nist_csf[]`、`d3fend_techniques[]`、`atlas_techniques[]`。`SkillDetail` 加 `body`(方法论全文)。
- 列表项**不含**重字段(rule 的 description / skill 的 body),详情才带。

## 与其他模块的交互

- 与 category 的关系:每个 category 通过 `owasp_refs/cwes/asvs_chapters` 从这份规则库里挑相关规则注入 prompt(`_get_rules_block`,每类 ≤30 条),按 `skill_subdomains` 等选 skill。本 API 让前端能反查"某 CWE/OWASP 下有哪些规则"。
- 只读,不影响扫描链路;`rule_id` 含斜杠(semgrep id)用 `{rule_id:path}` 匹配。

## 影响范围 / 验证方式

- 改动:仅 `app/api/routes/admin.py`(+4 端点 + 只读 registry 缓存)。
- 测试:`app/tests/api/test_admin_ai_rules_skills.py`(列表 total>2000、过滤、分页、详情、404、鉴权;顺带验证语料库加载正常);全量 `pytest` 通过。
- 端到端见部署验证。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-08 | 新建:rules(2038+ASVS)+ skills(159)只读浏览 API(B1) | FEAT-020 |
