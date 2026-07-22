# 扫描引擎目录(控制台观测)

> 让控制台以**数据驱动**方式展示所有扫描引擎(观测 + 配置入口),引擎保持全局。设计见 [DISC-004](../changelog/DISC-004-scan-engines-console.md),实现见 [FEAT-028](../changelog/FEAT-028-engine-catalog-endpoint.md)。

## 需求背景

引擎是插件式代码(`ScanEngine` Protocol,`scan.py::_build_default_engines` 注册)。新增引擎"类型"是代码 + 二进制的事,不是 UI 操作。控制台要能**观测 / 开关 / 调参**已注册引擎;新引擎在代码里加好后**自动出现**在控制台。

## 数据结构 / 数据库设计

无 DB 变更。声明式目录 `ENGINE_CATALOG` 在 [engines/catalog.py](../../backend/app/services/engines/catalog.py),非入库数据。

## 配置项

无新增。每引擎参数复用全局 `/config`(engines 组),按 `config_keys` 归类;引擎全局,不随项目。

## 接口列表

| 路径 | 方法 | 鉴权 | 说明 |
|---|---|---|---|
| `/api/admin/engines` | GET | `X-Admin-Token` | 只读引擎目录:`{items:[{name,display,kind,enabled,binary_present,optional,config_keys}]}` |

- `enabled`:是否在活跃引擎集(`ai_opus` 由 `AI_ENGINE_DUAL_PASS` 门控)。
- `binary_present`:健康探测(`shutil.which` 探二进制;AI 引擎探 LLM 客户端可达)。
- `config_keys`:该引擎的 Settings 键,前端据此从 `/config` 拉取分组展示。

## 与其他模块的交互(含失败降级)

- **配置**:改参数走 `PUT /config`(引擎构造期烘焙,写后 `invalidate_scanner` 重建才生效)。
- **成本/运行**:复用 `scan_engine_runs` + `/cost-stats`/`/cost-runs`,按统一 `engine_name` 聚合(FEAT-028 收敛了 findings/cost/目录三处引擎名)。
- **降级**:`binary_present=false` 的引擎照常列出并标降级(缺二进制运行时 `skipped`,非隐藏)。

## 影响范围 / 验证方式

- 只读端点,无 DB / 无新配置。tripwire `test_engine_catalog_matches_roster` 保证目录与真实引擎集同步。
- 新增引擎:实现 Protocol → 注册 → 加 Settings 键(标 `engines`)+ `.env.example` → 装二进制 → 加 `ENGINE_CATALOG` 条目 → 控制台自动显示(前端零改动)。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-10 | 新建:`GET /engines` 目录端点 + engine_name 统一 | FEAT-028 |
