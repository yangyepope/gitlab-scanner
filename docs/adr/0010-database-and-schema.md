# 数据库选型与 Schema

## Status

Accepted

## Context

Phase 1 把所有运行时数据放在内存里（ScanTask 历史 / dedup 集 / manifest 静态层）。
Phase 2 引入"接口发现 + 出站调用 + 跨服务追踪"，这些数据：

- 跨多次扫描重用（接口画像不需要每次重算）
- 跨服务查询（A 服务扫描时查 B 服务的接口）
- 历史可追溯（同 service 不同 SHA 提取的接口对比）
- 数据量增长（11 个服务 × 几十个接口 × 多个 SHA）

内存方案无法满足，需要持久化。

## Decision

### 选 PostgreSQL（生产）+ SQLite（开发/测试）

- 通过 SQLAlchemy 2.0 async + 驱动抽象层切换：
  - `postgresql+asyncpg://...`  → 生产
  - `sqlite+aiosqlite:///...`    → 本地开发 / 单元测试
- 单元测试用 `sqlite+aiosqlite:///:memory:`，每个测试一个全新引擎，零状态泄漏
- DATABASE_URL 通过 Settings 配置，环境变量可覆盖

### 用 SQLAlchemy 2.0 ORM（不用裸 SQL）

理由：
- 类型安全（Mapped[str | None]）
- 数据库无关（同一 model 跑 SQLite 和 Postgres）
- 跟 FastAPI / Pydantic 共生关系好
- 异步 IO（async sessions）

### 用 Alembic 做迁移

理由：
- Schema 一定会变（业务画像字段、跨服务追踪扩展等）
- 自动从 ORM 模型生成迁移文件
- 版本化、可回滚

### Schema 设计原则

1. **不在 DB 复制 Manifest 的静态层**
   - services 仍以 YAML 为真理来源（ADR-0007）
   - DB 只放"动态层"和"派生层"
   - service_name 字段做软引用（不加 FK），简化生命周期

2. **接口表 (service_interfaces) 同时承担三种数据来源**
   - source = `openapi` / `code` / `both`
   - 业务画像字段（business_summary 等）启动 NULL，AI 后续填

3. **出站调用 (service_outbound_calls) 保留原始 URL**
   - 即使变量化 URL 暂时无法解析，也先记录
   - resolution 字段标 `literal` / `variable` / `unresolved`
   - 派生层（cross_service_links）只匹配 literal 的

4. **派生表用 FK + ON DELETE CASCADE**
   - cross_service_links 跟随 outbound_call / interface 生命周期
   - 接口/调用记录被删时，对应的链路自动清理

## Consequences

### 好处

- 单元测试快（内存 SQLite）
- 生产可用 PostgreSQL（asyncpg 高性能）
- 业务画像字段可逐步填充，不影响已有数据
- Manifest 仍是 YAML（不强行数据库化）

### 代价

- 多了一份依赖（PostgreSQL 容器、连接池）
- Alembic 迁移要写好（autogenerate 有边角，需要 review）
- service_name 是软引用，重命名服务时要手工同步

### 不做的事

- **不**在 DB 里存 ScanTask 历史（仍内存，重启丢失，可接受）
- **不**在 DB 里存 dedup 集（同上）
- **不**在 DB 里存 ServiceGroupManifest 的静态层（YAML 是真理）
- **不**实现复杂的 Repository / Service 层抽象（直接用 SQLAlchemy session）
