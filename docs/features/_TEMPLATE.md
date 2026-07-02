# {功能名}

> 一句话说明这个功能在整条链路中的位置(归属哪个阶段:webhook 解析 / 调度 / source / 扫描引擎 / 后处理 / API)。
> 关联:ADR-XXXX(架构决策)、[DISC-XXX](../changelog/DISC-XXX-xxx.md)(方案讨论)、[FEAT-XXX](../changelog/FEAT-XXX-xxx.md)(变更日志)。
>
> **使用说明(写完删掉本段):**
> 1. 复制本文件为 `docs/features/{功能名}.md`(kebab-case,如 `source-sync.md`);
> 2. 不适用的小节写"无",**不要删小节**——"无"本身是信息(比如"无 DB 变更");
> 3. 同步在 `docs/changelog/` 建 FEAT-/FIX- 变更日志,并更新其 README.md 索引;
> 4. 后续每次修改本功能,在文末《修改记录》追加一行,不新建文档。

## 需求背景

<!-- 为什么要做:解决什么问题、不做会怎样。引用讨论过程用 DISC 链接,不要复述。 -->

## 数据结构 / 数据库设计

<!-- 涉及的 Pydantic 模型、SQLAlchemy 表(表名 + 关键字段 + 语义)。 -->
<!-- 有 schema 变更时必须写 Alembic 迁移文件路径:backend/app/db/migrations/versions/xxx.py -->
<!-- 无 DB 变更就写:无 DB schema 变更,无 Alembic 迁移。 -->

| 表 / 模型 | 字段 | 类型 | 说明 |
|-----------|------|------|------|
|           |      |      |      |

## 配置项

<!-- 新增/修改的 Settings 字段(core/config.py),默认值 + 语义;必须已同步 .env.example。无则写"无"。 -->

| 配置项 | 默认值 | 说明 |
|--------|--------|------|
|        |        |      |

## 接口列表

<!-- 对外 HTTP 接口(路径 / 方法 / 参数 / 返回值 / 鉴权)。内部函数契约(Protocol / 关键签名)也写在这里。无则写"无"。 -->

| 方法 | 路径 | 参数 | 返回 | 鉴权 |
|------|------|------|------|------|
|      |      |      |      |      |

## 与其他模块 / 扫描引擎的交互

<!-- 上游谁调它、它调下游谁(parser / mapper / coordinator / source / RealScanner / 某引擎 / DB)。 -->
<!-- 失败行为必须写清:超时 / 缺二进制 / 空数据时降级成什么(skipped / error / [] / 回落默认)。 -->

## 影响范围

<!-- 修改的文件清单(路径级),以及会波及的既有功能。这一节是 reviewer 和后续排障的入口。 -->

- `backend/app/...` —
- 测试:`backend/app/tests/...`

## 验证方式

<!-- 具体 pytest 命令 + 至少一条实际行为验证(curl / 查表 / 看日志),不能只写"测试通过"。 -->

```bash
cd backend && pytest app/tests/...
```

## 修改记录

<!-- 每次改动追加一行,最新的在最上面。 -->

| 日期 | 变更 | 关联 changelog |
|------|------|----------------|
| YYYY-MM-DD | 初版 | [FEAT-XXX](../changelog/FEAT-XXX-xxx.md) |
