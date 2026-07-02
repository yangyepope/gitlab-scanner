# AI 调用链 Provider 家族(AI scope 来源)

> AI 引擎扫描每个接口前,要决定"给 LLM 看哪些代码"。这份 scope 由 `CallGraphProvider` 提供:
> 输入接口 handler,输出从它**可达的方法列表**(+源码行范围),再由 `assemble_code_bundle` 拼成 prompt。
> 关联:ADR-0015 §4/§5(scope 装配 + 多语言调度)、ADR-0016(互证)、DISC-001 / FEAT-002。

## 需求背景

整文件丢给 LLM 又粗又费 token,且看不到跨文件调用。以接口为基准(ADR-0005)就需要"从 handler 出发的真实调用链"作为 scope。

## 数据结构

- `ReachableMethod(fqn, file_path, start_line, end_line)` —— 一个可达方法(`file_path` 相对 code_root)。
- `InterfaceScope(interface_id, handler_fqn, ..., reachable, code_bundle, truncated)` —— 装配产物。
- `CallGraphProvider` 协议:`async reachable_from(*, code_root, interface) -> list[ReachableMethod]`。

所有 provider 产出同一形状;无 DB schema,无 Alembic 迁移。

## Provider 列表

| Provider | 来源 | 用途 | 失败行为 |
|----------|------|------|---------|
| `StubCallGraphProvider` | 读 handler 整个文件 | 兜底 | 文件缺失 → `[]` |
| `CodeQLCallGraphProvider` | CodeQL 自定义 `.ql` 调用图 | Java 精准调用链(需建 DB) | 缺二进制/超时/失败 → `[]` |
| `MemoryCallGraphProvider` | `codebase-memory-mcp` 图谱(tree-sitter+LSP) | **Java 主调用链**(快、免 DB、多语言) | 缺二进制/index 失败/超时/坏输出 → `[]` |
| `FallbackCallGraphProvider(primary, secondary)` | 组合 | primary 空则用 secondary | 透传 |
| `LanguageAwareCallGraphProvider(providers, default)` | 组合 | 按接口文件扩展名路由语言 | 未知语言 → default |

## 当前生产接线(`RealScanner._build_default_engines`,scan.py)

```
LanguageAwareCallGraphProvider(
    providers = {
        "java":   Fallback(memory → Fallback(codeql → stub)),
        "kotlin": 同上,                      # CodeQL/memory 都覆盖 Kotlin
    },
    default = StubCallGraphProvider(),         # 非 Java:整文件(待各语言 provider 落地)
)
```

**DISC-001 选项 C**:Java 上 `MemoryCallGraphProvider` 为主力,CodeQL 退备胎,Stub 兜底。每层空即降级,链路自愈。

## MemoryCallGraphProvider 细节

- **两步子进程**:`index_repository`(`mode=fast`,每 code_root 一次,project 名按 code_root 缓存)+ **每接口一次** `query_graph`(OPTIONAL MATCH:自身 body + `CALLS*1..MAX_DEPTH` 可达,一个 round-trip)。
- **handler 匹配**:`name=<method>` AND `qualified_name CONTAINS "<类FQN>."`(图谱 qualified_name 是路径前缀式,但包含包+类 FQN;**结尾点锚定路径段边界**,避免误配 `XxxV2` 等前缀兄弟类)。
- **重要边界**:它只做**结构**(调用图),**不做污点/数据流**;不替代 `CodeQLEngine` 安全套件。
- **配置**(`core/config.py` + `.env.example`):`MEMORY_GRAPH_BINARY` / `MEMORY_GRAPH_INDEX_TIMEOUT_SECONDS` / `MEMORY_GRAPH_QUERY_TIMEOUT_SECONDS` / `MEMORY_GRAPH_MAX_DEPTH` / `MEMORY_GRAPH_MAX_REACHABLE` / `MEMORY_GRAPH_CACHE_DIR` / `MEMORY_GRAPH_CACHE_MAX_PROJECTS`。
- **缓存治理**(FEAT-003):`codebase-memory-mcp` 把图 `.db` 存在 `$HOME/.cache/codebase-memory-mcp/`(无专用配置项,只认 `HOME`)。因 `RealScanner` 是全进程单例,provider 的 project 缓存会随扫过的每个 `(repo, sha)` **在容器生命周期内只增不减**。两条治理:
  - **迁移**:provider 只给 memory 子进程注入 `HOME=MEMORY_GRAPH_CACHE_DIR`(默认 `<CACHE_DIR>/memory-graph`),图落在受管 `scanner-cache` 卷、归 `DISK_FREE_MIN_PCT` 水位守卫管辖;scanner 真实 `HOME`(`.m2` / `claude` CLI)不受影响。首次使用时清空该目录(图是纯派生数据,跨重启无保留价值)。
  - **LRU 上限**:`MEMORY_GRAPH_CACHE_MAX_PROJECTS`(默认 16)。每次建新图后超限即对最老图调 `delete_project`,当前图永不被淘汰。上限须高于峰值并发扫描数,避免误删在用图。

## 与其他模块的交互

- 输出喂给 `build_scope` → `assemble_code_bundle` → AI prompt(`AIEngine._build_scopes`)。
- 与 `CrossServiceResolver` 正交:后者在 scope 上再追加 Feign 跨服务目标(ADR-0015 §6)。
- `CodeQLDatabaseBuilder` 仍被 `CodeQLEngine`(安全套件)与 `CodeQLCallGraphProvider`(备胎)共享,DB 不重复构建。

## 扩展点

- 给某语言加专用 provider:在 `LanguageAwareCallGraphProvider.providers` 注册一行即可,AI 引擎无感。
- 若要把 memory 也用于非 Java:把 `default` 从 `StubCallGraphProvider()` 换成 `MemoryCallGraphProvider()`(provider 的匹配按 `Method` 标签,泛化前需确认目标语言节点标签)。

## 影响范围

仅改变 Java/Kotlin 接口的 AI scope 来源;非 Java、CodeQL 安全套件均不受影响。

## 修改记录

- 2026-06-30(FEAT-002):新建本文档;新增 `MemoryCallGraphProvider`,Java 调用链改为 memory 主力 + CodeQL 备胎。
- 2026-06-30(code-review 修复):#1 `CONTAINS` 改结尾点锚定(避免前缀兄弟类误配);#2 self+reachable 合并为单次 OPTIONAL MATCH 查询(每接口子进程 2N→N)。
- 2026-07-01(FEAT-003):图缓存治理——`HOME` 注入迁移到 `MEMORY_GRAPH_CACHE_DIR`(受管卷,不污染真实 HOME)+ 启动清空 + `MEMORY_GRAPH_CACHE_MAX_PROJECTS` LRU 上限,治单例 provider 缓存在长命容器里只增不减。
