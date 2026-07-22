# 模型声明了表,却只靠 create_all 建、没进 Alembic 迁移史

- **编号:** BUG-001
- **首次发现:** 2026-07-06
- **严重度:** 高
- **关联修复:** [FIX-005](../changelog/FIX-005-backfill-scan-runs-migration.md) · **沉淀规则:** CLAUDE.md《SQLAlchemy 2.0(异步)》第 4 条

> **这份文档存在的唯一目的:让同类 bug 不再发生。**
> 单次修复的完整叙述写在 [FIX-005](../changelog/FIX-005-backfill-scan-runs-migration.md),这里不复述。

## 现象

新机器 / 空库 `alembic upgrade head` 建不出 `scan_runs` / `ai_plan_runs`;后续 FK 到 `scan_runs`
的迁移(`d4a9c2f1e7b8` 建 `scan_engine_runs`)在 Postgres 上直接失败。现网因 FIX-003 `stamp head`
收编老 `create_all` 库而被长期掩盖。

## 根因(架构级)

存在**两条并行的建表路径**且不对账:`create_all`(从 `Base.metadata` 一次性建全)与 Alembic 迁移史
(增量 DDL)。项目早期用 `create_all` 起库,迁移史是后来才补的**部分回填**——于是"模型里有、迁移史里没有"
的表可以静默存在。只要现网都走 `stamp head` 收编,缺口永远不暴露;直到某张缺表的表被 FK 引用、或需要
在空库上 `upgrade head`,才炸出来。属自检表里的**"只让当前在跑的环境通过"**:老库能跑 ≠ 迁移史完整。

## 复发防线(Tripwire)

- **测试**:`backend/app/tests/db/test_migrations_match_models.py::test_upgrade_head_builds_all_model_tables`
  —— 在临时空库上跑 `alembic upgrade head`,断言建出的表集 == `Base.metadata` 表集。任何"模型有表、
  迁移史没建"的情况立即变红,并打印缺失表名。
  ```bash
  cd backend && pytest app/tests/db/test_migrations_match_models.py
  ```
- **入口约束**:补历史 create_all 表时,迁移须**幂等**(`sa.inspect(bind).get_table_names()` 存在即跳过),
  且插到"第一个引用它的迁移之前",以免打挂已 `stamp` 的现网库。

## 关联规则

- CLAUDE.md《SQLAlchemy 2.0(异步)》第 4 条 —— 「新增表必须进迁移史,不能只靠 `create_all`」。

## 复发记录

| 日期 | 又发生在哪 | 防线为何没拦住 | 加强措施 |
|------|-----------|----------------|----------|
| —    | 暂无      | —              | —        |
