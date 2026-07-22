# 系统画像(System Profile)——被扫描目标系统的系统级画像层

- **编号:** FEAT-029
- **日期:** 2026-07-11
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** —

## 需求背景

平台此前对被扫描目标系统的理解是**碎片化**的:接口清单在 `service_interfaces`、
风险在 `findings`、业务理解在 `service_knowledge_docs`/`service_profiles`,但没有
一个"系统级视角"把「框架 / 技术流程 / 暴露面 / 风险点」聚成一份可读的系统画像。
安全工程师上手一个陌生服务时需要逐表拼凑。

四维现状:
- **暴露面** ✅ 已有(`service_interfaces` + feign/outbound/cross_service)。
- **风险点** ✅ 已有(`findings` + `finding_groups` + 接口 P0/P1/P2)。
- **系统框架** ⚠️ 缺失:language 检测后不落库,framework 是手填 manifest 字段,
  无版本/依赖/架构分层派生。
- **技术流程/调用链** ❌ 未持久化:CodeQL 调用图只在 AI prompt 组装时临时用一次。

## 讨论过程

- **独立模块 vs 复用**:决定做**独立的系统级画像层**,但**引用**已有明细(暴露面
  存 interface id、风险存 finding id),同一事实不存两份(遵守"不双轨")。
- **生成时机**:每次扫描自动生成(流水线末尾一个阶段)+ 支持前端手动重生成。
- **深度**:确定性提取(解析 pom/gradle 拿框架/依赖/版本、包名+注解分层、读 DB 聚合)
  + 一次 AI 合成(系统概述叙述 + 关键请求流);AI 失败降级保留确定性部分。
- **重生成免拉源码**:同一 sha = 同一代码 = 同一框架事实,重生成复用已存 framework,
  只刷新 DB 聚合 + AI 叙述,不必重拉仓库。

## 技术实现

- **新表 `service_system_profiles`**(`app/db/models.py:ServiceSystemProfileRow`):
  四维 JSON(framework/surface/flow/risks)+ narrative + generator_version + 成本元数据。
  UNIQUE `(project, service_name, sha)`;行本身即 resume 标记。
  迁移 `app/db/migrations/versions/abb9f11d8aa4_add_service_system_profiles.py`。
- **新包 `app/services/profiling/`**:
  - `framework.py` 确定性框架检测(复用 `dispatch.detector.detect_languages`,
    解析 pom.xml/build.gradle,注解+包名分层)。
  - `aggregate.py` 读 DB 聚合 surface/risk/flow(只存 id 引用)。
  - `synth.py` 一次 AI 合成叙述+关键流,失败降级(仿 verifier)。
  - `builder.py` 编排(`build` 全量 / `rebuild` 免源码);`writer.py` 幂等 upsert +
    `has_current_profile` resume;`version.py` PROFILE_VERSION 指纹。
- **流水线接线**(`app/services/scan.py`):`RealScanner` 加 `profile_builder=` 参数
  (lazy default,仿 `risk_classifier`);在 `finding_review` 之后、`close_run` 之前
  插入 `system_profile` 阶段,soft-fail、`record_engine_run("system_profile")` 计成本。
  admin `_STAGE_ORDER` 加 `system_profile`。
- **配置**:`SYSTEM_PROFILE_ENABLED`(默认 true)、`SYSTEM_PROFILE_MODEL`(空=回落
  `AI_ENGINE_MODEL`);已同步 `.env.example` 与 `config_store._CATEGORY`(ai 组)。
- **admin API**(`app/api/routes/admin.py`,复用单一 router + `require_admin_token`):
  - `GET /services/{name}/system-profile?sha=&project=`
  - `GET /services/{name}/system-profile/history`
  - `POST /services/{name}/system-profile/regenerate`

## 验证方式

```bash
cd backend && .venv/bin/python -m pytest \
  app/tests/services/profiling app/tests/api/test_admin_system_profile.py \
  app/tests/services/test_scan.py app/tests/db -q
```

全量 `pytest` 1087 passed(新增 26 条)。实际行为:对一个服务触发扫描后查
`service_system_profiles` 落一行、`scan_engine_runs` 有 `system_profile` 成本行;
`GET /api/admin/services/{name}/system-profile` 返回四维 + narrative;
`POST .../regenerate` 后 `generated_at` 更新。

## 扩展:渗透视角(recon)维

同日追加第五块 `recon`(为渗透测试打底),仍遵守"引用不双轨":
- **entry_points**:P0/P1 接口 = 优先攻击入口(引用接口 id)。
- **trust_boundaries**:出站 host + Feign 目标 = 该服务信任/依赖的外部边界。
- **injection_candidates**:命中注入类 CWE(SQLi/XSS/命令注入/SSRF/反序列化/…)的 open
  findings,按 CWE 归类(引用 finding id)。
- **not_derivable_from_code**:显式记录代码侧无法判定的项(外部可达性、运行时鉴权是否
  真正挂载)——留主机/部署侧,不臆造。
新增 `recon` JSON 列(迁移 `5275abe3020d_add_system_profile_recon.py`,nullable 兼容旧行);
`PROMPT_VERSION` bump 到 v2,旧画像重扫/重生成时自动重算填充。
