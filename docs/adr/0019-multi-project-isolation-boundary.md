# ADR-0019: 多项目隔离边界 —— 项目取代服务组成为分析/隔离边界

## Status

Accepted(2026-07-09)。修订 [ADR-0006](0006-cross-service-tracking-via-manifest.md)(服务组作跨服务追踪单元)。落地见 FEAT-024(M1)/ FEAT-025(M2 数据隔离)/ FEAT-026(废除 default)/ FEAT-027(M3 每项目配置覆盖)——**全部已上线**。

## Context

工具原本是**单项目**:一份 `MANIFEST_PATH` YAML = 全部服务,所有 DB 行按裸 `service_name` 键(无 project 维度),跨服务追踪边界是「服务组」(ADR-0006)。要接第二个团队/项目只能替换 manifest,会丢旧项目。

用户要求多项目并存、控制台增删、**不删旧项目就能加新项目**,且明确了边界语义(经 grill 澄清):

- 一个项目 = 一个团队的整片服务,**跨多个仓库**(如 `aigs-middleground` = 11 个互调仓库 = 1 个项目)。
- **项目内**照常跨服务/跨仓分析(Feign、跨服务调用);**项目之间**互不分析、互不共享数据。
- GitLab 凭据 / webhook secret / admin token **全局共享一套**(不做每项目凭据)。

## Decision

1. **「项目 (Project)」成为最高边界**,同时承担三重角色:项目级隔离、跨服务分析范围、数据归属域。原「服务组 (Service Group)」降级为**项目内的可选子分组**(展示用),不再是分析边界。
2. **cardinality**:项目 `1:N` 服务/仓库;**一个仓库(`repo_url`)只能归一个项目**。加服务时若该 `repo_url` 已属别的项目 → 拒绝(409)。保证 webhook 按 `repo_url` 路由后,命中的服务必然同属一个项目,零歧义。
3. **数据隔离**:service 域各表(findings / service_interfaces / service_knowledge_docs / scan_runs / service_profiles 等 10 张)加 `project` 列,身份键升为 `(project, service_name)`;跨服务解析(Feign/link/互证)限定**同项目内**。**无 default 项目**——首次导入时每个 manifest 组 = 一个项目(key=组名),存量数据按组名归属(FEAT-026 修订)。
4. **配置分层**:AI category / 自定义规则·skills = **全局共享**(跨项目一套知识库);扫描行为 knob 中在扫描时按项目解析的(`AI_ENGINE_VERIFY` / `AI_ENGINE_VERIFY_SEVERITIES` / `AI_ENGINE_CONCURRENCY`)= **每项目可覆盖**(默认全局,FEAT-027);模型 / 双-pass 在引擎构造期决定,保持全局;知识/接口/finding 天然按项目隔离。
5. **服务定义 DB 化**:项目与服务从 YAML 迁到 DB(`projects` / `services` 表),运行时 manifest 从 DB 组装;YAML 降为首次导入手段。

## Consequences

- **好**:多项目并存、控制台自助增删项目、数据强隔离、加项目不动旧的;每项目可独立调 prompt/规则/verify。
- **代价 / 放弃**:放弃"同一仓库给多个项目分别扫"的灵活性(用不上,换来路由确定);放弃跨项目的跨服务分析(用户明确不需要)。
- **blast radius**:10 张 `service_name` 表加列 + 回填 + 唯一约束并入 project(M2);跨服务解析、admin 列表、扫描链路都要透传/过滤 project。每步 `default` 回填保证向后兼容。
- **命名**:项目维度 `project` 与 `ChangeEvent.project_id`(GitLab 数字仓库 ID)是两回事,代码/文档区分。
- 与 ADR-0006 的关系:ADR-0006 的"服务组=跨服务追踪单元"被本 ADR 修订为"项目=跨服务追踪单元";服务组保留为子分组概念但不再承载边界语义。
