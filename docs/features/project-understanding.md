# 项目理解可编辑(接口画像 + 服务级 profile + AI 上下文预览)

> AI 扫描/分级靠"项目理解"判断风险。本功能让运营者能人工修正接口业务画像(并锁定,防 AI 覆盖)、补充服务级业务描述、并预览"AI 到底看到什么"。
> 关联:[FEAT-022](../changelog/FEAT-022-editable-project-understanding.md)、[knowledge-ingestion-classification](knowledge-ingestion-classification.md)。

## 需求背景

项目理解三块过去均不可人工干预:manifest(静态无描述)、接口级画像(AI 填、只读)、`service_context`(实时拼、不可见)。安全工程师需要纠正 AI 的误判(如把某接口从 P2 提到 P0)、补业务背景、核对喂给 AI 的上下文。

## 数据结构 / 数据库设计

- `ServiceInterfaceRow.human_locked`(bool)——人工改画像即锁,分级跳过。
- `ServiceProfileRow`(`service_profiles`,[models.py](../../backend/app/db/models.py)):`service_name`唯一 / `business_summary` / `description`(均 Text)/ `updated_at,by`。
- 迁移 `d4e5f6a7b8c9`。默认 false / 空表 = 行为不变。

## 配置项

无。

## 接口列表(`/api/admin`,`X-Admin-Token`)

| 方法 | 路径 | 参数/Body | 说明 |
|---|---|---|---|
| PUT | `/interfaces/{id}` | `{business_summary?,sensitivity?,op_type?,risk_level?,description?,human_locked?,updated_by?}` | 改画像;编辑即锁,`human_locked=false` 解锁 |
| GET | `/services/{name}/profile` | — | 服务级 profile(无则空字段) |
| PUT | `/services/{name}/profile` | `{business_summary?,description?,updated_by?}` | upsert |
| DELETE | `/services/{name}/profile` | — | 删除;404 |
| GET | `/services/{name}/ai-context` | `?sha=` | 预览 `build_ai_context` 全文(只读) |

## 与其他模块 / 扫描引擎的交互(含失败降级)

- **风险分级**([risk/classify.py](../../backend/app/services/risk/classify.py)):`todo` 排除 `human_locked`;锁定行保留人工值。
- **AI 上下文**([knowledge/context.py](../../backend/app/services/knowledge/context.py)):`_render_service_profile` 段置于知识文档前,`build_ai_context` 折入 → AI 扫描 + 分级 + verifier 都看到。
- **预览一致性**:`ai-context` 端点复用同一 `build_ai_context`,所见即所用。
- **热加载**:接口/profile 每扫描从 DB 读,编辑下次扫描生效,无需 invalidate。

## 影响范围 / 验证方式

- 影响文件见 [FEAT-022](../changelog/FEAT-022-editable-project-understanding.md)。
- `cd backend && pytest app/tests/api/test_admin_project_understanding.py app/tests/services/risk/test_classify.py`;全量 1041 passed。
- 端到端:PUT 接口 risk_level=P0 → 锁定、分级不覆盖;PUT 服务 profile → `GET .../ai-context` 含该描述 + 接口清单。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-08 | 新建:接口画像可编辑+锁定、服务级 profile、ai-context 预览(D) | FEAT-022 |
| 2026-07-09 | 读模型 `InterfaceItem` 加性暴露 `human_locked`(供控制台「已锁定/AI 托管」UI);修复 `get_interface` 对有 findings 的接口 500(FindingItem 漏 `last_seen_scan_run_id`) | FIX-012 / BUG-005 |
