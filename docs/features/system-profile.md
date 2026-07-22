# 系统画像(System Profile)

> 位置:扫描后处理阶段(`RealScanner._scan_body` 的最后一个阶段 `system_profile`,在
> `finding_review` 之后、`close_run` 之前)+ admin 只读/重生成端点。
> 关联:[FEAT-029](../changelog/FEAT-029-system-profile.md)。

## 需求背景

为被扫描目标系统提供一份**系统级视图**,把散落的四维聚成一处、可读:框架 / 技术流程 /
暴露面 / 风险点。暴露面与风险点已有明细表,画像**引用**它们(存 id),只新增缺失的框架
派生 + 技术流程持久化 + 系统级聚合与 AI 叙述,不产生双轨数据。

## 数据结构 / 数据库设计

新表 `service_system_profiles`(`ServiceSystemProfileRow`)。迁移:
`backend/app/db/migrations/versions/abb9f11d8aa4_add_service_system_profiles.py`。

| 字段 | 类型 | 说明 |
|------|------|------|
| project / service_name / sha | str | 作用域;UNIQUE `(project,service_name,sha)` |
| framework | JSON | languages / framework / framework_version / build_tool / key_dependencies[] / layers[] |
| surface | JSON | total_endpoints / by_risk / by_method / **sensitive_interface_ids[]** / feign_count / outbound_count(引用接口 id) |
| flow | JSON | outbound[] / cross_service[] / feign[] / key_flows[](引用 outbound_call_id / interface_id) |
| risks | JSON | open_by_severity / **top_finding_ids[]** / themes / group_count(引用 finding id) |
| recon | JSON(可空) | 渗透视角:entry_points[](P0/P1 接口引用)/ trust_boundaries[](出站+Feign)/ injection_candidates[](注入类 CWE 的 finding 引用)/ not_derivable_from_code[] |
| narrative | Text | AI 生成的系统概述 markdown |
| generator_version | str | PROFILE_VERSION 指纹;行本身即 resume 标记 |
| model / input_tokens / output_tokens / generated_at | — | 成本与出处 |

## 配置项

| 配置项 | 默认值 | 说明 |
|--------|--------|------|
| SYSTEM_PROFILE_ENABLED | true | 关掉则扫描不生成画像 |
| SYSTEM_PROFILE_MODEL | ""(空) | 空=回落 `AI_ENGINE_MODEL` |

已同步 `.env.example` 与 `config_store._CATEGORY`(ai 组,可在全局配置页调)。

## 接口列表

| 方法 | 路径 | 参数 | 返回 | 鉴权 |
|------|------|------|------|------|
| GET | `/services/{name}/system-profile` | `sha?`,`project?` | 最新或指定 sha 画像;无则 404 | X-Admin-Token |
| GET | `/services/{name}/system-profile/history` | `project?` | 已画像 sha 列表(新→旧) | X-Admin-Token |
| POST | `/services/{name}/system-profile/regenerate` | `project?` | 免源码刷新最新画像聚合+叙述 | X-Admin-Token |

内部契约:`SystemProfileBuilder.build(session,*,service_name,sha,project,code_root,...)`
(全量,扫描阶段用)/ `.rebuild(session,*,...,framework:dict)`(免源码,重生成用)。

## 与其他模块 / 扫描引擎的交互

- 上游:`RealScanner._scan_body` 在末尾调 `profile_builder.build()` → `upsert_system_profile`,
  同一事务;`record_engine_run("system_profile")` 计成本(伪引擎,不进引擎目录)。
- 复用:`dispatch.detector.detect_languages`、`knowledge.context.build_ai_context`、
  `engines.ai.client.build_ai_client/parse_json_response`。
- **失败降级**:AI 未配置/失败 → narrative 写"AI 合成不可用",确定性四维照常落库;
  builder 的 fs/DB 异常由扫描阶段 `except (OSError, SQLAlchemyError)` soft-fail 兜住,
  不中止扫描;`SYSTEM_PROFILE_ENABLED=false` 整段跳过。
- resume:某 sha 已有当前 `generator_version` 画像 → 阶段跳过;PROFILE_VERSION 指纹
  覆盖提示词+分层规则,逻辑一改旧画像自动失效重生成。
- **技术流程(flow)数据来源**(FEAT-031):`flow.feign[]` 由提取阶段的
  `service_feign_interfaces` 供给;`flow.outbound[]` 由 `OutboundCallExtractor` +
  `service_outbound_calls` 供给;`flow.cross_service[]` 由扫描末尾 `cross_service_links`
  阶段(`cross_link.compute_cross_links`,project 全量幂等重算)供给。三者均为
  **扫描派生**(未扫服务为空);跨服务边需**调用方与被调方都被扫过**才连出。

## 影响范围

- `backend/app/db/models.py`(新 Row)、`app/db/migrations/versions/abb9f11d8aa4_*.py`
- `backend/app/services/profiling/`(新包:version/framework/aggregate/synth/builder/writer)
- `backend/app/services/scan.py`(ctor 参数 + system_profile 阶段)
- `backend/app/api/routes/admin.py`(3 端点 + `_STAGE_ORDER`)
- `backend/app/core/config.py` + `.env.example` + `app/services/config_store.py`(配置项)
- 测试:`app/tests/services/profiling/`、`app/tests/api/test_admin_system_profile.py`、
  `app/tests/services/test_scan.py`(2 条新阶段测试)

## 验证方式

```bash
cd backend && .venv/bin/python -m pytest \
  app/tests/services/profiling app/tests/api/test_admin_system_profile.py \
  app/tests/services/test_scan.py app/tests/db -q
```

实际行为:扫描后查 `service_system_profiles` 落行 + `scan_engine_runs` 有
`system_profile` 行;`GET /api/admin/services/{name}/system-profile` 返回四维+narrative。

## 修改记录

- 2026-07-11 FEAT-029 首次落地。
- 2026-07-11 加**渗透视角(recon)**维:`aggregate_recon` 派生入口点(P0/P1 接口)/
  信任边界(出站+Feign)/ 注入点候选(注入类 CWE 的 open findings),`recon` JSON 列
  (迁移 `5275abe3020d_*`)+ 喂入 AI 叙述;PROMPT_VERSION → v2(旧画像重扫/重生成时
  自动重算)。网络可达性/运行时鉴权明确列为"代码侧不可判",留主机侧。
- 2026-07-16 FEAT-031 接通**技术流程(flow)** 的 `outbound[]` / `cross_service[]`:
  此前 `service_outbound_calls` / `cross_service_links` 有表无 writer,flow 这两块恒空。
  新增 `OutboundCallExtractor`(Feign 调用点 + RestTemplate/WebClient)+
  `upsert_outbound_calls` + `cross_link.compute_cross_links`(project 全量幂等重算);
  新增 `cross_service_links` 扫描阶段(软失败,`_STAGE_ORDER` 注册)。跨服务目标解析
  用多信号(Feign url 占位符 + `services.app_name` 别名,迁移 `c1d2e3f4a5b6`),
  解决 Feign value/仓库名 ≠ 被调服务名。真实 dry-run 解析率 48% 且边全对。
