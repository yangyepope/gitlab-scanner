# 知识摄取分类 + 前端管理(service_knowledge_docs)

> 扫描时从服务源码摄取业务知识文档(`CLAUDE.md` / `docs/ai/**` 约定文档 + AI 判定为上下文的其它 `.md`),落 `service_knowledge_docs` 表,喂给 AI 扫描作项目理解。
> 本功能(FEAT-018 阶段 C)把**分类**落库(过去算出即丢)、把非 `ai_context` 文档也存下来供查看,并开放**增删改查**;只有 `ai_context` 进 AI 提示词,故 AI 行为不变。
> 关联:[FEAT-018](../changelog/FEAT-018-knowledge-classification-crud.md)、[ADR-0011](../adr/ADR-0011-business-knowledge-via-claude-md.md)。

## 需求背景

分类器早有 `ai_context|user_doc|ops_doc|skip` 四分类,但只用于"留不留",类别本身丢弃、非 ai_context 文档不入库,整表也无 API。控制台需要看清"AI 摄取了哪些项目知识、各是什么类",并能人工纠正分类 / 补充 / 删除。

## 数据结构 / 数据库设计

`ServiceKnowledgeDocRow`([models.py](../../backend/app/db/models.py)),新增:

| 列 | 类型 | 说明 |
|---|---|---|
| `classification` | str NULL | `ai_context`(喂 AI)/ `user_doc` / `ops_doc`(仅可见)。NULL=旧行→按 ai_context |
| `human_edited` | bool | 人工经 API 改过 → 再摄取不覆盖 |

原有列不变(`service_name/sha/doc_path` 唯一、`content/content_hash/source/classification_reason/classifier_prompt_version/created_at`)。`source` 取值扩展 `convention|ai_detected|manual`。

- **迁移**:`b2c3d4e5f6a7_add_knowledge_classification.py`,加两列 + 回填存量 `classification='ai_context'`。
- **无新 Settings / 环境变量。**

## 接口列表(`/api/admin`,`X-Admin-Token`)

| 方法 | 路径 | 参数/Body | 返回 |
|---|---|---|---|
| GET | `/services/{name}/knowledge` | `?sha=&classification=` | `{total, items[KnowledgeDocItem]}`(摘要 + `fed_to_ai`) |
| GET | `/knowledge/{id}` | — | `KnowledgeDocDetail`(含 content);404 |
| POST | `/services/{name}/knowledge` | `{sha, doc_path, content, classification}` | 201;`source=manual`+`human_edited=true`;重名 409 |
| PUT | `/knowledge/{id}` | `{content?, classification?}` | 改并置 `human_edited=true`;404 |
| DELETE | `/knowledge/{id}` | — | 204;404 |

## 与其他模块 / 扫描引擎的交互(含失败降级)

- **摄取**([classifier.py](../../backend/app/services/knowledge/classifier.py) `classify_candidates`):持久化非 `skip` 全部、带 `classification`;convention 文档标 `ai_context`([discovery.py](../../backend/app/services/knowledge/discovery.py))。分类器 LLM 对每个候选本就跑过 → 保留非 ai_context 结果零额外成本。
- **写入**([writer.py](../../backend/app/services/knowledge/writer.py) `upsert_docs`):写 `classification`;遇 `human_edited` 行跳过覆盖。
- **AI 喂给**([context.py](../../backend/app/services/knowledge/context.py) `_render_service_knowledge`):`classification=='ai_context' OR IS NULL` 过滤 → user_doc/ops_doc 不进提示词,**AI 行为与旧版一致**。
- **热加载**:`build_ai_context` 每扫描读 DB → 知识编辑/新增下次扫描自动生效(无需 invalidate)。

> 注:摄取报告 `IngestionReport.ai_context_docs` / `ai_context_count` 现统计"所有保留的已分类文档"(含 user_doc/ops_doc),命名沿用历史;真正喂 AI 的以 `classification=='ai_context'` 为准。

## 影响范围 / 验证方式

- 影响文件见 [FEAT-018](../changelog/FEAT-018-knowledge-classification-crud.md)。
- `cd backend && pytest app/tests/services/knowledge app/tests/api/test_admin_knowledge.py`;全量 1025 passed。
- 端到端:`GET /services/{name}/knowledge` 看到分类 + `fed_to_ai`;`PUT` 改分类/内容置 human_edited;重扫验证人工编辑不被覆盖、user_doc 不进 AI 上下文。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-08 | 新建功能:分类落库 + CRUD + AI-feed 过滤 + human_edited 保护(阶段 C) | FEAT-018 |
