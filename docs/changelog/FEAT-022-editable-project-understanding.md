# 项目理解可编辑(接口画像 + 服务级 profile + AI 上下文预览)—— 阶段 D

- **编号:** FEAT-022
- **日期:** 2026-07-08
- **状态:** 已完成(阶段 D)
- **类型:** 新功能
- **关联:** 功能文档 [project-understanding](../features/project-understanding.md);收尾"AI 规则/知识/项目理解前端化"四块(A/C/B/D)

## 需求背景

"项目理解"分三块,过去都不可人工干预:manifest YAML(静态、无业务描述)、接口级业务画像(`business_summary/sensitivity/op_type/risk_level`,AI 填、API 只读)、`service_context`(实时拼、从不落库、不可见)。本阶段让:① 接口画像**可人工改并锁定**(AI 分级不再覆盖);② 新增**服务级人工业务描述**并入 AI 上下文;③ **预览** AI 到底看到什么。

## 数据结构 / 数据库设计

- `ServiceInterfaceRow` 加 `human_locked`(bool,人工改画像即锁,风险分级跳过)。
- 新表 `service_profiles`([`ServiceProfileRow`](../../backend/app/db/models.py)):`service_name`(唯一)、`business_summary`(Text)、`description`(Text)、`updated_at/by`。
- 迁移:`d4e5f6a7b8c9_add_interface_lock_and_service_profiles.py`(加列 + 建表)。默认 false / 空表 = 行为不变。

## 配置项

无。

## 接口列表(`/api/admin`,`X-Admin-Token`)

| 方法 | 路径 | 说明 |
|---|---|---|
| PUT | `/interfaces/{id}` | 改 `business_summary/sensitivity/op_type/risk_level/description`;编辑即 `human_locked=true`(传 `human_locked=false` 可解锁交还 AI);404 |
| GET | `/services/{name}/profile` | 服务级 profile(无则返回空字段,不 404) |
| PUT | `/services/{name}/profile` | upsert `business_summary/description` |
| DELETE | `/services/{name}/profile` | 删除;404 |
| GET | `/services/{name}/ai-context?sha=` | **预览** `build_ai_context` 拼装的完整上下文(只读) |

## 与其他模块的交互(含失败降级)

- **风险分级**([risk/classify.py](../../backend/app/services/risk/classify.py)):`todo` 过滤掉 `human_locked` 接口 → 人工判定不被 AI 覆盖(与知识 `human_edited` 同理)。
- **AI 上下文**([knowledge/context.py](../../backend/app/services/knowledge/context.py)):新增 `_render_service_profile` 段(置于知识文档之前,人工意图领先),`build_ai_context` 折入。
- **热加载**:接口行 / profile / 上下文均由分级、AIEngine、build_ai_context **每扫描从 DB 读** → 编辑下次扫描自动生效,无需 invalidate。
- **降级**:profile 不存在返回空(不报错);ai-context 预览与真实扫描走同一 `build_ai_context`,所见即所用。

## 影响范围 / 验证方式

- 改动:`models.py`、新迁移、`risk/classify.py`(跳过 locked)、`knowledge/context.py`(profile 段)、`admin.py`(5 端点)、`db/__init__.py`。
- 测试:`test_classify.py::test_risk_phase_skips_human_locked`、`test_admin_project_understanding.py`(接口编辑锁定/解锁、profile CRUD、ai-context 含 profile+接口);全量 **1041 passed**。
- 端到端见部署验证。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-08 | 新建:接口画像可编辑+锁定、服务级 profile、ai-context 预览(D) | FEAT-022 |
