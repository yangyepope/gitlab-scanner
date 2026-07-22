# 知识摄取分类持久化 + 前端可编辑(后端 API)—— 阶段 C

- **编号:** FEAT-018
- **日期:** 2026-07-08
- **状态:** 已完成(阶段 C)
- **类型:** 新功能
- **关联:** 功能文档 [knowledge-ingestion-classification](../features/knowledge-ingestion-classification.md);同批 [FEAT-017](FEAT-017-editable-ai-hunt-categories.md)(阶段 A)

## 需求背景

知识摄取(`service_knowledge_docs`)过去有两个缺口:① 分类器([classifier.py](../../backend/app/services/knowledge/classifier.py))算出了文档类别(`ai_context|user_doc|ops_doc|skip`)却**只用来过滤、结果丢弃**,非 `ai_context` 文档根本不入库;② 整张表**无任何 CRUD API**,前端看不见也改不了。本阶段把分类**落库**、把非 `ai_context` 文档也**存下来供查看**,并开放增删改查,让控制台能管理"AI 到底摄取了哪些项目知识、各是什么类"。

## 数据结构 / 数据库设计

`ServiceKnowledgeDocRow`([models.py](../../backend/app/db/models.py))新增两列:
- `classification`:`ai_context | user_doc | ops_doc`(NULL=旧行,视为 ai_context)。**只有 `ai_context` 会喂给 AI 扫描**;其余仅可见。
- `human_edited`:bool,人工经 API 改过则置真,**再摄取不覆盖**(人工编辑胜出),仿接口 `description`(dev 撰写)与 AI 填充字段分离的思路。

迁移:`backend/app/db/migrations/versions/b2c3d4e5f6a7_add_knowledge_classification.py`,加两列 + **回填**存量行 `classification='ai_context'`(存量都是喂 AI 的 → 与旧行为逐字一致)。

## 配置项

无新增 Settings / 环境变量。

## 接口列表(`X-Admin-Token` 鉴权)

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/services/{name}/knowledge?sha=&classification=` | 列出该服务知识文档(摘要,含 `fed_to_ai` 派生位),可按 sha/分类过滤 |
| GET | `/knowledge/{id}` | 详情(含完整 content) |
| POST | `/services/{name}/knowledge` | 手工新增(`source=manual`,`human_edited=true`);重名 409 |
| PUT | `/knowledge/{id}` | 改 content / classification;置 `human_edited=true` |
| DELETE | `/knowledge/{id}` | 删除 |

## 与其他模块的交互(含失败降级)

- **摄取链路**:`classify_candidates` 现持久化**非 skip**全部(含 user_doc/ops_doc)并带 `classification`;convention 文档标 `ai_context`;`upsert_docs` 写 `classification`、且遇 `human_edited` 行**跳过覆盖**。分类器 LLM 调用本就对每个候选跑过,保留非 ai_context 结果**零额外成本**(过去是算完丢弃)。
- **AI 上下文喂给**([context.py](../../backend/app/services/knowledge/context.py) `_render_service_knowledge`):查询加 `classification == 'ai_context' OR IS NULL` 过滤 → **AI 行为与旧版逐字一致**,user_doc/ops_doc 不进提示词。
- **热加载**:`build_ai_context` 每扫描从 DB 读,故知识编辑/新增**下次扫描自动生效,无需 invalidate**(不同于 category 需 invalidate 清引擎缓存)。
- **降级**:分类列 NULL(旧行)按 ai_context 处理,不丢上下文。

## 影响范围 / 验证方式

- 改动:`models.py`、新迁移、`knowledge/{discovery,classifier,writer,context}.py`、`admin.py`(5 端点)。
- 测试:`test_ingestor.py`(+user_doc 存但不喂 AI、+human_edited 不被再摄取覆盖)、`test_classifier.py`(改为断言只丢 skip、保留分类)、`test_admin_knowledge.py`(CRUD/鉴权/fed_to_ai/冲突);全量 `pytest` 1025 passed。
- 端到端见下方部署验证。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-08 | 新建:知识分类落库 + 非 ai_context 可见 + human_edited 保护 + CRUD API + AI-feed 过滤 | FEAT-018 阶段 C |
