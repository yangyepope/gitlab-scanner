# MemoryCallGraphProvider — codebase-memory 作 Java AI 调用链主力

- **编号:** FEAT-002
- **日期:** 2026-06-30
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** DISC-001

## 需求背景

见 [DISC-001](DISC-001-codebase-memory-call-graph.md)。结论:用本地代码知识图谱 `codebase-memory-mcp` 作为 AI 引擎 **Java** scope 的主调用链来源(选项 C),CodeQL 退为备胎,整文件 Stub 兜底。结构分析,不替代 CodeQL 污点扫描。

## 技术实现

### 新增文件

- `backend/app/services/engines/ai/memory_call_graph_provider.py`
  - `MemoryCallGraphProvider` 实现 `CallGraphProvider.reachable_from` 协议。
  - 两步子进程(走注入的 `SubprocessRunner`,测试可 stub):
    1. `cli index_repository {"repo_path": <root>, "mode": "fast"}` —— 每个 code_root 建一次图,**结果(project 名)按 code_root 缓存**;`mode=fast` 保留类型感知 CALLS 解析,跳过 similarity/semantic,最快。
    2. `cli query_graph {"project": <p>, "query": <cypher>}` —— **每接口一次查询**(OPTIONAL MATCH:handler 自身 body + `CALLS*1..N` 变深可达,一个 round-trip 拿全)。
  - **handler 匹配**:`interface.handler` 是 Java FQN `com.x.UserController.list`;图谱 `qualified_name` 是路径前缀式但**包含**包+类 FQN。故按 `name = <method>` AND `qualified_name CONTAINS "<类FQN>."` 匹配——**结尾点把类锚定到路径段边界**,避免 `com.x.UserController` 误配兄弟类 `com.x.UserControllerV2`。
  - **降级**:缺二进制 / index 失败(缓存为 None 不重试)/ 查询超时 / JSON 异常 / 无匹配 → 一律返回 `[]`,由 `FallbackCallGraphProvider` 落到 CodeQL→Stub,**绝不抛穿扫描**。

- `backend/app/tests/services/engines/test_memory_call_graph_provider.py` —— 18 用例:happy path、自身+可达去重、无 callee 仅返回自身、查询载荷断言(OPTIONAL MATCH + 结尾点锚定 + 深度)、index 跨接口缓存、handler 解析、全部降级路径(缺二进制/index 失败不重试/无 project/超时/坏 JSON/非零退出/坏行丢弃/stdout 杂日志容错)。

### 改动文件

- `services/scan.py`:Java provider 链由 `Fallback(codeql → stub)` 改为 `Fallback(memory → Fallback(codeql → stub))`;`kotlin` 复用(CodeQL 把 Kotlin 并入 java,memory 也支持)。非 Java 的 `default` 仍是 Stub。
- `engines/ai/__init__.py`:导出 `MemoryCallGraphProvider`。
- `core/config.py`:新增 `MEMORY_GRAPH_BINARY` / `MEMORY_GRAPH_INDEX_TIMEOUT_SECONDS` / `MEMORY_GRAPH_QUERY_TIMEOUT_SECONDS` / `MEMORY_GRAPH_MAX_DEPTH` / `MEMORY_GRAPH_MAX_REACHABLE`。
- `.env.example`:同步上述配置(注释式可选覆盖,与 `CODEQL_*` 同风格;`.env` 无需改,靠默认值)。
- **工具接入(部署)**:`bin/install-tools.sh` 新增 `install_codebase_memory`(下载 v0.8.1 standard portable + SHA256 校验 + 解压到 `bin/`);`backend/Dockerfile` runtime ENV 加 `MEMORY_GRAPH_BINARY`;`bin/env.sh` 加 export + 缺失告警。版本 pin `CODEBASE_MEMORY_VERSION=0.8.1`(带 renovate 注释)。

### 接口/数据结构变更

- 无 DB schema 变更,无 Alembic 迁移。`ReachableMethod` / `InterfaceScope` 契约不变,新 provider 产出同一形状。

## 验证方式

```bash
cd backend
pytest app/tests/services/engines/test_memory_call_graph_provider.py   # 18 passed
pytest app/tests/services/engines/ app/tests/services/test_scan.py      # 394 passed(回归)
```

真实行为验证(非 stub,真 binary):对 `/home/dreamer/aigs-security` 跑 handler `com.paraview.aam.sts.service.OidcService.validateAuthorizeRequest`,返回 5 个可达方法 —— 含 handler 自身(187-219 行)+ `getRedirectUri`/`isRedirectUriMatch` 等 redirect_uri 校验链,跨 `sts-web`→`aam-parent` 模块,`file_path` 相对 code_root、行号正确。

## 影响范围

- 仅 Java/Kotlin 接口的 AI scope 来源改变;其它语言不变。
- CodeQL 安全套件 `CodeQLEngine` 不受影响。
- 运行时新增:首次扫某服务会多一次 `index_repository`(`mode=fast`,缓存),之后每接口若干次轻量图查询;失败全降级。
- 详细 provider 家族说明见 [docs/features/ai-call-graph-providers.md](../features/ai-call-graph-providers.md)。
