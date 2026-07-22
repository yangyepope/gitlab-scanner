# 跨服务调用拓扑:出站调用点提取 + cross_service_links 计算

- **编号:** FEAT-031
- **日期:** 2026-07-16
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** (无)

## 需求背景

系统画像的「架构流程 · 跨服务调用」一直没有数据。排查发现是**功能从未接线**,不是没扫:

| 表 | 写入端(修复前) | 现象 |
|---|---|---|
| `service_feign_interfaces` | ✅ `extractors/writer.py` | 有数据(Feign 契约列表) |
| `service_outbound_calls` | ❌ 无(仅测试手造) | 恒空 |
| `cross_service_links` | ❌ 无(仅测试手造) | 恒空 |

`aggregate_flow` / `project_rollup` 只**读**这三张表。`service_outbound_calls`
与 `cross_service_links` 的 Row / 迁移 / model 注释("Computed by matching
outbound_call.(target_host, target_path) against service_interfaces")早已存在,
但计算它们的代码从未写过 → 画像里 `outbound[]` / `cross_service[]` 恒为空数组,
无论扫多少服务都不变。属于死表 + 未实现的 compute。

## 讨论过程

覆盖范围与用户确认为 **Feign + 裸 HTTP 全做**(见协作记录):

- **Feign 路径**:目标服务在代码里显式声明(`@FeignClient(value=...)`),可靠,
  不需要猜 host→service 映射。复用 `ai/cross_service.py` 已有的 short-name/method
  调用点识别启发。
- **裸 HTTP 路径**(RestTemplate / WebClient):新写调用点提取 + URL 解析,host 经
  服务名 / `internal_url` 反查映射到目标服务。OkHttp / `java.net.http` 暂不覆盖
  (本栈罕见,列为已知限制)。

关键设计:
- **cross_service_links 全项目重算**:每次任一服务扫完都 project-scoped 重算,
  A→B 只要**两端都被扫过**就点亮,与扫描先后无关(幂等 replace-all)。
- **未匹配不静默丢**:URL 无法解析的调用点仍落 `service_outbound_calls`(resolution
  = `unresolved`,拓扑缺口可见),只是不产生 link(遵守「跳过不得产生静默缺口」规则)。
- **软失败**:cross-link 计算异常只 log,绝不中止扫描(与画像/复核同级)。

## 技术实现

**提取(`service_outbound_calls`)**
- `extractors/base.py`:新增 `ExtractedOutboundCall` 模型(kind/target_host/
  target_path/http_method/raw_url/resolution/confidence/file/line/caller_method)。
- `extractors/outbound.py`:新增 `OutboundCallExtractor.extract(code_root,
  feign_interfaces)`。三类来源:
  - **Feign 调用点**:用 Feign 库存(short-name / 驼峰变量名 + method)在代码里
    匹配 `client.method(` → host=target_service、path/verb 取自契约、high 置信。
  - **RestTemplate**:`getForObject`/`postForEntity`/`exchange(...,HttpMethod.X,...)`
    等;`put`/`delete`/`exchange`/`execute` 仅在 receiver 名含 `template` 时采信
    (避免 `map.put` 误判)。URL 字面量 → host/path;`${...}` → variable;变量 → unresolved。
  - **WebClient**:`.get().uri("...")` 流式单行形。
- `extractors/writer.py`:新增 `upsert_outbound_calls`(replace-all per
  (project, service_name),无 AI 字段,project 隔离)。

**计算(`cross_service_links`)**
- `services/cross_link.py`:新增 `compute_cross_links(session, *, project)`。
  按 outbound.target_host 解析目标服务(服务名 / `internal_url` host 反查),
  再按 (http_method, path) 匹配 `service_interfaces`,支持模板路径归一化
  (`/tenant/123` ≈ `/tenant/{id}`)与 ANY 方法通配;replace-all 幂等。

**接线(`scan.py`)**
- 提取阶段:`OutboundCallExtractor().extract(...)` + `upsert_outbound_calls`,
  与 interface/feign upsert 同事务;同事务写入本服务 `app_name`(见下)。
- 新增 `cross_service_links` 阶段(在 `system_profile` 之前,project 全量重算,
  软失败);`admin.py::_STAGE_ORDER` 注册该阶段(FIX-010 权威进度清单一致)。

**跨服务目标解析(GAP B — 多信号 + app-name 别名)**

真实 monorepo 上 Feign `value`/`name` 常≠被调服务名(`value="mdm-list"`、
`name="audit-client"`),`spring.application.name` 也可能≠仓库名(仓库
`audit-investigation` 跑作 app `audit`)。单靠 value 几乎连不出边。解析改多信号:
- 提取端(`outbound.py`):feign 调用点把 `@FeignClient` 的 `url`(如
  `${service.url.mdm}`)带进 `raw_url`。
- **新增 `services.app_name` 列**(迁移 `c1d2e3f4a5b6`,幂等 add_column):扫描时
  `cross_link.detect_app_name(code_root)` 从 `application*.yml`/`bootstrap*`/
  `.properties` 解析 `spring.application.name`,写入该服务行。
- compute 端(`cross_link.py`):`host_map` 键 = 服务名 ∪ `internal_url` host ∪
  `app_name`→服务名别名;`target_host` 直接命不中时,挖 `raw_url` 里 `${...}` 的
  点分段(排除调用方自身,防 `parafga.audit.*` 误连回 parafga)逐段命中。

效果(本地 `aigs-security` 10 服务离线 dry-run,不打 GitLab/LLM):37 条 outbound →
**18 条解析成边(48%)**,连出的边全部正确:`parafga→audit-investigation`(app-name
别名)、`audit-investigation→mdm`(url 占位符)、`aam-parent→tap/config/authz/sts` 等;
未连的余量均属本就连不出(`url="http://placeholder"`、外部 `iam`、路径未对上具体接口)。

## 验证方式

```bash
cd backend && python3 -m pytest \
  app/tests/services/extractors/test_outbound.py \
  app/tests/services/test_cross_link.py \
  app/tests/db/test_migrations_match_models.py -q
```

- `test_outbound.py`(12):Feign 变量/类名调用、RestTemplate 字面量/变量/exchange、
  `redisTemplate.delete` 等误判过滤、WebClient、test 目录跳过、非 Java 空。
- `test_cross_link.py`(20):Feign 边、裸 HTTP 模板路径匹配、`internal_url` host 映射、
  未暴露路径不连边、跨 project 隔离、unresolved 跳过、**目标后扫重算点亮**、幂等、
  outbound replace-all、**url 占位符挖掘**、**app-name 别名**、**调用方段不自连**、
  **版本段容忍 + 版本冲突不连 + 精确优先**、`detect_app_name`(yaml/properties/缺失/占位符)。
- `test_migrations_match_models.py`:`upgrade head` 表/列集含新 `services.app_name`。

全量回归:`python3 -m pytest -q` → 1206 passed。

## 生产验证(2026-07-16)

镜像整树部署到 prod(scanner 健康,迁移 `app_name`/`dast_target_url` 已在 Postgres 应用)。
因该环境无 `GITLAB_ACCESS_TOKEN`,无法重扫拉源码;改用**已部署的真实提取器**对缓存
源码(`/var/cache/gitlab-scanner/local/`)对 `aigs-middleground` 的 aam-parent /
audit-investigation 做零-LLM 零-GitLab 回填(调用 `OutboundCallExtractor` +
`upsert_outbound_calls` + `detect_app_name` + `compute_cross_links`,非重写)。

结果:outbound 提取 15 条正常、app_name 检测生效(audit-investigation→`audit`),但
**linked=0**——经核实是**正确行为**,非 bug,揭示两个真实约束:
1. **覆盖不足(主因)**:该 project 11 服务仅 3 个扫过接口;这批调用的目标
   authz/config/tap/mdm/tag 等 8 服务从未扫过,无 target 接口可连。跨服务边需**两端
   都扫过**——完整拓扑依赖全量重扫(受 token 阻塞)。
2. **调用方/提供方路径契约偏差**:唯一两端都扫过的候选 `aam-parent→sts`,`StsFeignClient`
   字面声明 `GET /api/auth/validate`,而 sts 实际暴露 `GET /api/v1/auth/validate`(差
   `/v1/`)。**已实现版本段容忍**(见下),该边现以 `low` confidence 连上。

**版本段容忍(接上 #2)**:`_match_interface` 在无精确结构匹配时回退——容忍一侧多/少一个
`v\d+` 段(`/api/auth/validate` ≈ `/api/v1/auth/validate`),但**版本冲突(v1 vs v2)不连**,
这类边一律 `low` confidence(可区分,供人复核)。不改动精确匹配路径 → 零回归,只新增此前
漏掉的边。测试:`test_provider_version_segment_tolerated` / `test_caller_version_segment_
tolerated` / `test_conflicting_versions_not_linked` / `test_exact_match_beats_version_fuzzy`。
prod 复验:`aigs-middleground` 重算 → `aam-parent→sts` linked=1(low)。

**仍待决**:全量拓扑需 `GITLAB_ACCESS_TOKEN` 重扫全部 11 服务(环境未配,硬阻塞)。回填写入
的 15 条 outbound + `audit` app_name + 1 条 link 标 `sha="manual-backfill"`,为部分数据
(仅 2/11 服务),准确但不完整,可保留或待全量重扫后覆盖。
