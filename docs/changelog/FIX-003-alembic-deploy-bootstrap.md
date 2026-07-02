# Alembic 未接管部署:迁移在生产从未执行

- **编号:** FIX-003
- **日期:** 2026-07-02
- **状态:** 已完成(代码 + 单测;镜像重建后活体验证)
- **类型:** Bug修复
- **关联:** [DISC-003](DISC-003-optimization-assessment.md) P1(FIX-002 排查时发现)

## 需求背景

FIX-002 排查时发现:镜像里**没有 `alembic.ini`**(Dockerfile 未 COPY),镜像里**没有同步驱动 psycopg2**(`env.py` 要把 `+asyncpg` 转 `+psycopg2`,但依赖里没有),生产 PG **没有 `alembic_version` 表**。

后果:schema 一直由 SQLAlchemy `create_all` 建立,**Alembic 迁移从未在生产执行过**。任何 schema/数据迁移(如 FIX-002 的 CWE 归一化)都只能手工 SQL,漂移风险随迭代累积。

## 根因

三个缺口叠加:(1) 迁移配置没进镜像;(2) 同步驱动没装;(3) 生产库是 `create_all` 建的,直接 `alembic upgrade head` 会试图重建已存在的表而失败——缺少"采用既有库"的一步。

## 技术实现

- `backend/pyproject.toml`:加 `psycopg2-binary>=2.9`(仅 Alembic 用的同步驱动;app 运行时仍 asyncpg,SQLite 迁移无需额外驱动)。
- `backend/Dockerfile`:`COPY backend/alembic.ini ./`;新增 `scripts/docker-entrypoint.sh` 并 `chmod +x`;`ENTRYPOINT` 改为 `tini -- /app/scripts/docker-entrypoint.sh`,CMD 仍 uvicorn。
- `backend/scripts/docker-entrypoint.sh`:`RUN_MIGRATIONS`(默认 true)时跑 bootstrap,再 `exec "$@"`。nvd-sync 在 compose 里**覆盖了 entrypoint**,天然不跑迁移——无需额外门控。
- `backend/scripts/db_bootstrap.py`:**幂等** bootstrap,`decide_action`:
  - 有 `alembic_version` → `upgrade head`(常规);
  - 无 version 但有 `findings` 表 → `stamp head`(采用 create_all 既有库,不重跑 DDL);
  - 无 version 且空库 → `upgrade head`(全新库,从迁移建全量)。

  `stamp head` 会跳过纯数据迁移(FIX-002),但 `upsert_finding` 写入即归一化 CWE,数据在下次扫描自愈(FIX-002 已述)。

## 验证方式

```bash
cd backend
pytest app/tests/services/test_db_bootstrap.py   # 4 passed(decide_action + url 转换)
pytest                                           # 全量回归
```

实际行为(重建镜像 + 重启,生产 PG 是既有 create_all 库):
- 首次启动 entrypoint 检测到无 `alembic_version` 但有 `findings` → **stamp head**;
- `select version_num from alembic_version` = 迁移链 head(`b7e2c1a9d4f0`);
- scanner healthz ok;再次重启 → 走 `upgrade head` 且 no-op(幂等)。

## 影响范围

- 仅 scanner 服务启动多一步迁移 bootstrap(nvd-sync 不受影响)。
- 镜像新增 psycopg2-binary(bundled libpq,无需额外 apt)。
- 此后 schema/数据变更走标准 `alembic revision` + 启动自动 `upgrade`,不再手工 SQL。
- 无接口 / 无数据结构变更(本修复是让既有迁移链在部署中真正生效)。
