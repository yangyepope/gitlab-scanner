# 扫描引擎目录端点 + engine_name 统一

- **编号:** FEAT-028
- **日期:** 2026-07-10
- **状态:** 已完成
- **类型:** 新功能
- **关联:** 落地 [DISC-004](DISC-004-scan-engines-console.md)(方案);引擎插件约定见 [CLAUDE.md](../../CLAUDE.md) 第三层「扫描引擎」

## 需求背景

把扫描引擎纳入控制台(观测 + 配置,引擎保持全局)。用户已定范围:只读目录端点,前端据此渲染;新引擎在代码里加好后自动出现。方案见 DISC-004。

## 技术实现

- **引擎目录**([engines/catalog.py](../../backend/app/services/engines/catalog.py)):声明式 `ENGINE_CATALOG`(每引擎:`name`(= `engine_name`)/`display`/`kind`/`config_keys`/`optional_key`/`binary_key`/`dual_pass_gated`)。`build_engine_catalog()` 读 live settings 计算 `enabled`(ai_opus 由 `AI_ENGINE_DUAL_PASS` 门控)/`binary_present`(`shutil.which` 探二进制;AI 引擎探客户端可达)/`optional`。**不构造引擎**(无副作用)。
- **端点**:`GET /api/admin/engines`(只读,全局,无 project 维度)→ `{items:[{name,display,kind,enabled,binary_present,optional,config_keys}]}`。
- **配置/成本复用**:每引擎参数走现有 `GET/PUT /config`(engines 组,按 `config_keys` 归类);成本走 `scan_engine_runs` + `/cost-stats`/`/cost-runs` 按 `engine_name` 聚合。

### 正面修复:engine_name 双轨

实现目录时发现旧双轨:`findings.engine` 用模块常量(`"semgrep"`),但 `scan_engine_runs.engine_name` 因子进程引擎未暴露 `engine_name` 实例属性、`scan.py` 回退到**类名**(`"SemgrepEngine"`)——同一引擎两个名字,前端按引擎聚合成本会对不上。

正面修复:给 6 个子进程引擎类加 `engine_name = ENGINE_NAME` 类属性(AI 引擎本就有)。`scan.py::_run_engine` 的 `getattr(engine, "engine_name", ...)` 即刻拿到统一名。三处(findings.engine / scan_engine_runs.engine_name / 引擎目录 name)统一为 `semgrep/trivy/trufflehog/dependency_check/codeql/spotbugs/ai_sonnet/ai_opus`。

- **行为变更**:`scan_engine_runs.engine_name` 与 resume 的 `engines_completed` 现记统一名。存量被中断的 run 若 `engines_completed` 里是旧类名,续跑时对不上会**重跑该引擎**(重扫,非数据丢失)。成本 UI 尚未上线,存量旧行不影响。

## 数据结构 / 数据库设计

无 DB 变更。无新配置项(`.env.example` 不变)。

## 接口列表

`GET /api/admin/engines`(`X-Admin-Token`)——只读,返回引擎目录。

## 影响范围 / 验证方式

- 改动:新 `engines/catalog.py`;`admin.py`(`GET /engines` + 响应模型);6 个引擎类加 `engine_name`。
- 测试:`app/tests/services/engines/test_catalog.py` —— **tripwire** `test_engine_catalog_matches_roster`(构造真实引擎集,断言每个 `engine_name` 都有目录条目;新引擎漏加目录 → 红)+ 目录字段/健康 shape + ai_opus 随 dual_pass 门控。全量 **1064 passed**。
- 端到端(实例已验):`GET /engines` 返回 8 引擎,二进制健康正确,`ai_opus` enabled=False(本部署 dual-pass 关)。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-10 | 新建:`GET /engines` 目录端点 + engine_name 双轨收敛 + tripwire | FEAT-028 |
