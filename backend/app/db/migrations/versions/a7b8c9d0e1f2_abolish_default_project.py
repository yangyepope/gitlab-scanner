"""abolish the `default` project — rekey existing data to its manifest group

Revision ID: a7b8c9d0e1f2
Revises: f6a7b8c9d0e1
Create Date: 2026-07-09 12:30:00.000000

FEAT-026 / ADR-0019 修订:不再有 catch-all `default` 项目。存量数据(M1 导入时
塞进 `default`,但每条 service 的 `group_name` 记录了它真正的 manifest 组)一次性
按 `group_name` 迁移到"以组名为 key 的项目"(如 `aigs-middleground`),并删除
`default` 项目行。findings.dedup_key 的 `default|` 前缀同步改写为 `<group>|`。

可移植(SQLite/PG 同源)、幂等式:空库(无 default 数据)→ 直接返回,无操作,
故 tripwire(空 SQLite)与新装库不受影响。
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "a7b8c9d0e1f2"
down_revision: Union[str, None] = "f6a7b8c9d0e1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_DATA_TABLES = [
    "service_interfaces", "service_outbound_calls", "service_knowledge_docs",
    "service_feign_interfaces", "findings", "finding_groups", "scan_runs",
    "ai_plan_runs", "interface_risk_runs", "service_profiles",
]
_CUT = len("default") + 1   # substr start after "default"


def upgrade() -> None:
    conn = op.get_bind()
    rows = conn.execute(sa.text(
        "SELECT name, group_name FROM services WHERE project = 'default'"
    )).fetchall()
    mapping = {r[0]: r[1] for r in rows}
    if not mapping:
        return   # fresh / no legacy default data → nothing to migrate

    # 1. services.project ← its group_name
    conn.execute(sa.text(
        "UPDATE services SET project = group_name WHERE project = 'default'"
    ))

    # 2. every service-domain table: 'default' → owning service's group
    for tbl in _DATA_TABLES:
        for name, grp in mapping.items():
            conn.execute(
                sa.text(
                    f"UPDATE {tbl} SET project = :g "
                    "WHERE project = 'default' AND service_name = :n"
                ),
                {"g": grp, "n": name},
            )

    # 3. findings.dedup_key: 'default|…' → '<group>|…'
    for name, grp in mapping.items():
        conn.execute(
            sa.text(
                f"UPDATE findings SET dedup_key = :g || substr(dedup_key, {_CUT}) "
                "WHERE service_name = :n AND dedup_key LIKE 'default|%'"
            ),
            {"g": grp, "n": name},
        )

    # 4. projects registry: create a project per group, drop 'default'
    for grp in set(mapping.values()):
        exists = conn.execute(
            sa.text("SELECT 1 FROM projects WHERE key = :k"), {"k": grp}
        ).first()
        if not exists:
            conn.execute(
                sa.text(
                    "INSERT INTO projects (key, name, enabled, created_at) "
                    "VALUES (:k, :k, true, CURRENT_TIMESTAMP)"
                ),
                {"k": grp},
            )
    conn.execute(sa.text("DELETE FROM projects WHERE key = 'default'"))


def downgrade() -> None:
    # Irreversible data reassignment; leave as a no-op (re-run upgrade-forward).
    pass
