# 每项目扫描配置覆盖 —— verify / 严重度 / 并发按项目可覆盖(规则保持全局)

- **编号:** FEAT-027
- **日期:** 2026-07-10
- **状态:** 已完成
- **类型:** 新功能
- **关联:** 多项目 M3;落地 [ADR-0019](../adr/0019-multi-project-isolation-boundary.md) §4「配置分层」;上游 [FEAT-025](FEAT-025-multi-project-m2-isolation.md)/[FEAT-026](FEAT-026-abolish-default-project.md);功能文档 [multi-project](../features/multi-project.md)

## 需求背景

多项目并存后,扫描行为需要按项目差异化:比如项目 A 关掉 AI verify 省 token、项目 B 只对 CRITICAL 做二次复核。但 category / 自定义规则 / skills 是**全局共享**的知识库,不该按项目分叉。用户定:**规则类全局,扫描配置项目可覆盖**。

## 讨论过程 / 范围裁定

扫描配置里能干净地做成项目级的,是 AI 引擎**在扫描时按目标项目读取**的那几个 knob:

- **纳入(每项目可覆盖)**:`AI_ENGINE_VERIFY`(verify 开关)、`AI_ENGINE_VERIFY_SEVERITIES`(选择性 verify 严重度)、`AI_ENGINE_CONCURRENCY`(AI 并发)。
- **不纳入(保持全局)**:AI category / 自定义规则 / skills(共享知识库);`AI_ENGINE_MODEL` / `AI_ENGINE_OPUS_MODEL` / `AI_ENGINE_DUAL_PASS`(在 `RealScanner._build_default_engines` **构造期**决定引擎集/模型,不是扫描时按项目解析;做成项目级要重构引擎构造,价值低)。

裁定原则:**只暴露真正被按项目消费的键**,不做「设了却不生效」的空档(项目一贯的反补丁原则)。`project_config_store.PER_PROJECT_KEYS` 就是被 `AIEngine.scan` 实际 wired 的那 3 个键,一一对应。

## 技术实现

- **数据结构**:新表 `project_config`(`ProjectConfigRow`,[models.py](../../backend/app/db/models.py)):稀疏,一行 = 某项目对某 key 的覆盖(`(project, key)` 唯一 + `project` 索引)。迁移 [b8c9d0e1f2a3](../../backend/app/db/migrations/versions/b8c9d0e1f2a3_add_project_config.py)。**无回填**:空表 = 所有项目用全局值,行为不变。
- **解析层**:[project_config_store.py](../../backend/app/services/project_config_store.py):`resolve_scan_config(session, project)` 返回 3 个键的**有效值** = 项目覆盖行存在则用它、否则 `settings.<key>`;值校验复用 `config_store._coerce`(同一 Settings 字段的类型/约束)。CRUD:`set_overrides`(全有或全无,非法/非可覆盖键报错)/`delete_override`/`describe`。
- **消费点**([AIEngine.scan](../../backend/app/services/engines/ai/engine.py)):`scan()` 拿到目标 `project` 后**一次性解析**有效配置,写到 `self._verify_enabled` / `self._verify_severities` / `self._concurrency`(遵循既有「同一引擎实例一次只跑一个 scan」的假设——`self._project` / `self._tech_stack` 早已这么用)。verify 块改读 `self._verify_severities`(原来直接读全局 settings);信号量用解析后的并发。构造期显式传入的 `concurrency=`(测试)仍优先。
- **接口**([admin.py](../../backend/app/api/routes/admin.py)):`GET/PUT /projects/{key}/config`、`DELETE /projects/{key}/config/{config_key}`。PUT/GET 校验项目存在(404)。**无需重建 scanner** —— 配置在扫描时按项目解析,不是引擎构造期烘焙。删项目时级联删其 `project_config` 行。

## 配置项

无新增环境变量:可覆盖的都是 `Settings` 已有字段,`.env.example` 不变。新增的是**运行时项目级覆盖**(存 `project_config` 表,非 env)。

## 影响范围 / 验证方式

- 改动:`models.py` / `db/__init__.py` / 新 `project_config_store.py` / `engine.py` / `admin.py` / 新迁移。附带修正:`ServiceSummary.project` 由 `str` 改 `str | None`(与 `Service.project` 本身的可空一致——纯 YAML 注入的服务无 project);`/services` 计数测试的注入服务补 `project="default"` 与其 findings 对齐(M2 遗留的测试数据不一致)。
- 测试:`test_admin_projects.py` +6(config CRUD / 校验 / 404 / 级联删);`test_ai_engine.py` +1(`test_per_project_config_override_wins`:全局 verify ON,项目 pB 覆盖 OFF → pB 无 scan_verdict、无覆盖的 pA 有)。全量 **1061 passed**。
- 迁移可逆(up/down/up 均通过)。端到端(实例已验):`GET` 列 3 键默认=全局;`PUT` 覆盖 verify=false + 严重度=CRITICAL → effective/overridden 生效;非可覆盖键 `AI_ENGINE_MODEL` → 400;`DELETE` → 回落全局。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-10 | M3 新建:每项目 verify/严重度/并发覆盖 + project_config 表 + CRUD;规则/模型保持全局 | FEAT-027 |
