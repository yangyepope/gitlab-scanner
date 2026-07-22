# 废除 default 项目 —— 每个 manifest 组 = 一个项目,存量按组名归属

- **编号:** FEAT-026
- **日期:** 2026-07-09
- **状态:** 已完成
- **类型:** 新功能 / 重构
- **关联:** 修订 [ADR-0019](../adr/0019-multi-project-isolation-boundary.md)、[FEAT-024](FEAT-024-multi-project-m1.md)/[FEAT-025](FEAT-025-multi-project-m2-isolation.md);功能文档 [multi-project](../features/multi-project.md)

## 需求背景

M1/M2 把存量单项目数据 backfill 进一个通用 `default` 项目——语义别扭:那 11 个服务本就是 `aigs-middleground` 这套,不该叫 default。用户明确「**不该有 default 项目**」:数据要归属**有意义的项目名**,配置里"有些该全局"另说(M3)。

## 技术实现

- **导入改为「每个 manifest 组 = 一个项目」**([project_store.py](../../backend/app/services/project_store.py) `import_manifest_to_db`):首次导入时,每个 `ServiceGroup` 建一个项目(key=组名),其服务 `project=组名`。**不再有 `default`**。`ensure_default_project` → 通用 `ensure_project(key,name)`。lifespan 去掉 default 播种。
- **存量数据一次性迁移**(迁移 `a7b8c9d0e1f2`):可移植、幂等式(空库直接返回)。把 `project='default'` 的服务按各自 `group_name` 重新归属;10 张 service 域表按"服务→组"映射改 `project`;`findings.dedup_key` 的 `default|` 前缀改写为 `<组名>|`;projects 表建组名项目、删 `default` 行。
- **兜底串串**:代码里 `project` 参数默认值仍是字符串 `"default"`(仅测试/无 manifest 的降级用);生产 manifest 从 DB 组装、服务都带真实 project,不会落到该兜底。

## 数据结构 / 数据库设计

无新表。迁移改数据 + projects 行。存量 `default` → `aigs-middleground`(11 服务 + 1040 findings)。

## 影响范围 / 验证方式

- 改动:`project_store.py`、`main.py`(lifespan)、新迁移;测试 `test_project_store.py`(改为断言按组建项目、无 default)。全量 **1054 passed**。
- 端到端(实例已验):部署后唯一项目 `aigs-middleground`(11 svc / 1040 findings),dedup_key 全 `aigs-middleground|` 前缀,**default 项目行 0**,findings 数不变(零丢失)。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-09 | 废除 default 项目:每组一项目 + 存量按组名迁移 | FEAT-026 |
