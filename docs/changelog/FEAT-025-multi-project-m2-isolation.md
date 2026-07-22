# 多项目支持 M2 —— 数据隔离(project 落各表 + 写读链路透传)

- **编号:** FEAT-025
- **日期:** 2026-07-09
- **状态:** 已完成(M2;M3 每项目配置覆盖待续)
- **类型:** 新功能
- **关联:** [ADR-0019](../adr/0019-multi-project-isolation-boundary.md)、[FEAT-024](FEAT-024-multi-project-m1.md)(M1);功能文档 [multi-project](../features/multi-project.md)

## 需求背景

M1 让项目/服务 DB 化、可增删,但 findings/接口/知识等仍按裸 `service_name` 键(无 project 维度)——多项目**同名服务会串数据**。M2 把 `project` 落到 service 域各表并透传写读链路,达成真正隔离:项目内跨服务分析照常、**项目间不串、不跨**。

## 数据结构 / 数据库设计

10 张 service 域表加 `project` 列(server_default `'default'`)+ 索引;4 张含 service_name 的唯一约束并入 project(`interfaces`/`knowledge`/`feign`/`profiles`——跨项目可能同名如 `config`/`resource`);`findings.dedup_key` 写入侧并入 `project|` 段,迁移把存量 dedup_key 加 `default|` 前缀(防重扫变重复)。`scan_runs`/`ai_plan_runs`/`interface_risk_runs` 唯一性已由 `started_at`/`interface_id`(全局 PK)保证,只加列。迁移:`f6a7b8c9d0e1`(加列+索引+改 4 uq+dedup_key 回填)。

## 配置项

无。project 由 `ServiceChange.service.project`(M1 从 DB 组装 manifest 时带上)贯穿全链路,缺省 `default`。

## 与其他模块的交互(写入 + 读取都按 project)

- **写入**:RealScanner 取 `sc.service.project`,stamp 到工具引擎 finding;AIEngine stamp 自己的 finding(`self._project`);`upsert_finding` 落 `row.project`;`open_or_resume_run`/`upsert_interfaces`/`upsert_feign_interfaces`/`upsert_docs`/`record_ai_plan_attempt`/`record_risk_classification_attempt` 各落 project。**接口/feign/知识的 stale-delete 与 upsert 查询均并入 project**(否则会误删/误命中另一项目同名服务)。
- **读取/分析(限同项目)**:`build_ai_context` 及其全部 renderer(profile/knowledge/interfaces/outbound/历史FP)、风险分级接口查询、`corroborate`(含 finding_groups)、**跨服务 Feign 解析**(`CrossServiceResolver` 的 feign 清单 + 目标接口匹配)全部按 project 过滤 → 跨服务分析不跨项目。
- **admin**:`GET /admin/findings?project=` 过滤;`GET /admin/services/{name}/ai-context?project=` 预览指定项目上下文。
- **降级**:所有新参数缺省 `default`;存量单项目数据全在 `default`,行为不变。

## 影响范围 / 验证方式

- 改动:`models.py`(10 表)、迁移、`findings/writer.py`(dedup_key+project)、`scan.py`(透传)、`engines/ai/engine.py`+`cross_service.py`、`extractors/writer.py`、`knowledge/{ingestor,writer,context}.py`、`risk/classify.py`、`findings/{review,corroboration}.py`、`scan_resume.py`、`admin.py`。
- 测试:`test_dedup_key_scoped_by_project`、`test_upsert_isolates_same_service_across_projects`、迁移 tripwire;全量 **1053 passed**。
- 端到端见部署验证。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-09 | 新建 M2:project 落 10 表 + 写读链路透传 + 跨服务限同项目 + dedup_key 隔离 | FEAT-025 |
