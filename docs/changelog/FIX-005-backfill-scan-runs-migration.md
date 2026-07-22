# scan_runs / ai_plan_runs 补进迁移史(create_all-only 表补全)

- **编号:** FIX-005
- **日期:** 2026-07-06
- **状态:** 已完成
- **类型:** Bug修复
- **关联 PR / Issue:** 关联 [FIX-003](FIX-003-alembic-deploy-bootstrap.md)(Alembic 部署引导)、[FEAT-010](FEAT-010-scan-heartbeat.md)(触发发现)
- **防复发档案:** [BUG-001](../bugs/BUG-001-model-table-missing-from-migrations.md)

## 需求背景 / 现象

`scan_runs` 与 `ai_plan_runs`(scan-resume checkpoint 表,task #174)历史上只由 SQLAlchemy
`create_all` 建、从未进 Alembic 迁移史。后果:

- 新机器 / 空库 `alembic upgrade head` 建不出这两张表;
- 紧随其后的 `d4a9c2f1e7b8` 迁移创建 `scan_engine_runs` 并 FK 到 `scan_runs.id`,在 Postgres 上
  会因 `scan_runs` 不存在而直接失败(SQLite 因不强制 FK 而"假成功",留下缺表的库)。

现网靠 FIX-003 的 `stamp head` 收编老 `create_all` 库(表已在),所以问题被长期掩盖;做 FEAT-010
心跳(要 `ALTER scan_runs`)时验证空库 upgrade 才暴露。

## 技术实现

- 盘点:`Base.metadata` 15 张表逐一比对迁移史,确认仅 `scan_runs`、`ai_plan_runs` 缺失
  (`interface_risk_runs` 已由 `a1c7d9e2f4b3` 建)。
- 新迁移 `backend/app/db/migrations/versions/f2d6b4c8a1e0_backfill_scan_runs_ai_plan_runs.py`,
  **插在 `c3f8a1e6b2d9` 与 `d4a9c2f1e7b8` 之间**(即"第一个 FK 到 scan_runs 的迁移之前"),
  并把 `d4a9c2f1e7b8.down_revision` 由 `c3f8a1e6b2d9` 改指向 `f2d6b4c8a1e0`。
- **幂等**:`upgrade` 用 `sa.inspect(bind).get_table_names()`,表已存在则跳过创建——现网已 `stamp`
  的库无论停在哪个版本都不会被"表已存在"打挂。
- `scan_runs` 在此迁移建的是**心跳列之前**的形态(不含 `last_heartbeat`),由后续 `e5b1d3a8c9f4`
  负责 `ALTER ADD`,保持线性历史"此处建表 → 彼处演进"。
- 幂等定位:插在 d4a9 之前是硬约束(Postgres FK),而非可选——放到链尾会让 d4a9 在空库上先跑而失败。

## 验证方式

```bash
cd backend
pytest app/tests/db/test_migrations_match_models.py   # tripwire:upgrade head 表集 == 模型表集
alembic heads                                          # 单一 head e5b1d3a8c9f4
```

实测三条路径均通过:
1. **空库** `alembic upgrade head` → 15 张表全建齐、与 `create_all` 完全一致、`scan_runs` 末带 `last_heartbeat`。
2. **老库**(scan_runs/ai_plan_runs 已存在,`stamp` 在 f2d6 之下的 c3f8) `upgrade head` → f2d6 幂等跳过、
   链跑到 head、原有数据保留、`app_config`/`scan_engine_runs` 正常新建。
3. **老库 stamp 在 d4a9/e5b1**:f2d6 为其祖先,Alembic 直接判为已应用,不执行。
4. 全量 `pytest`:959 passed。
