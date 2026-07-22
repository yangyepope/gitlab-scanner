# DAST 靶子与授权地基(线二前置)

- **编号:** FEAT-033
- **日期:** 2026-07-16
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** [DISC-005](DISC-005-strix-kali-dast-integration.md)

## 需求背景

线二(借 strix Kali 镜像补 DAST,[DISC-005](DISC-005-strix-kali-dast-integration.md))的地基。主动 DAST 真往靶子打 payload,写引擎前先把"靶子 URL + 每项目授权"这两块前置做扎实、fail-closed。

功能设计文档:[docs/features/dast-target-scope.md](../features/dast-target-scope.md)。

## 技术实现

- **靶子 URL**:`services` 表新增 `dast_target_url`(可空),专用字段不复用 `internal_url`(后者是集群内部标识、未必可达)。同步 pydantic `Service`、`project_store` 双向映射、admin service CRUD、Alembic 迁移 `f2a9c6d4e7b1`。
- **每项目授权**:全局 Settings `DAST_ENABLED`(默认 `False`)+ `DAST_SCOPE_ALLOWLIST`(默认 `[]`),加入 `PER_PROJECT_KEYS`(FEAT-027 每项目可覆盖)+ `config_store._CATEGORY`(engines)+ `.env.example`。
- **唯一授权入口**:`app/services/dast/scope.py::resolve_dast_target(session, project, service_name)` → 三闸(项目启用 ∧ 有 target_url ∧ host 命中 allowlist)才返回靶子,否则 `allowed=False` + 可区分 `reason`(遵 FIX-007 不静默跳过)。host 匹配支持精确 + `*.suffix`(不含 apex)。DAST 引擎(下一轮)在此闸后才发包。

## 验证方式

```bash
cd backend && pytest app/tests/services/dast/ app/tests/api/test_admin_projects.py app/tests/db/test_migrations_match_models.py
# 新增 15 例;全量 1180 passed,零回归
```

行为验证(部署后):`alembic upgrade head` 建出列;填 `dast_target_url` + 项目开 `DAST_ENABLED` + host 入 allowlist → `resolve_dast_target` allowed;否则拒绝且 reason 正确。
