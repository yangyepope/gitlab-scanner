# 引入 codebase-memory 作为 AI 引擎调用链来源

- **编号:** DISC-001
- **日期:** 2026-06-30
- **状态:** 已完成
- **类型:** 调研讨论
- **关联 PR / Issue:** 见 FEAT-002

## 需求背景

AI 引擎扫描每个接口时,要决定"给 LLM 看哪些代码"(scope)。现状(ADR-0015 §5):

- **Java**:`CodeQLCallGraphProvider` 跑自定义 `.ql` 算调用链——精准,但要先构建 CodeQL DB,**重、慢(enterprise 仓 15-25 min)、未装时不可用**。
- **其它语言**(Python/Go/TS…):没有 `.ql`,退化为 `StubCallGraphProvider`(整文件)——粗、费 token、看不到跨文件调用。

用户已安装 `codebase-memory-mcp`(tree-sitter + 类型感知 LSP 调用解析,158 语言,纯本地、无 LLM)。问题:能否用它提升漏洞扫描。

## 讨论过程

### 在真实目标项目上的验证(`/home/dreamer/aigs-security`,1800 Java 文件)

| 能力 | 实测 |
|------|------|
| API/路由发现 | 495 路由、110 Controller |
| 调用图 | **40264 条 CALLS 边**,跨模块自动连通(实测 `/authorize` OIDC 链穿 sts-web→connector→common-core) |
| 跨服务 | HTTP_CALLS 40 + gRPC_CALLS 11 |
| 复杂度热点 | 揪出 `ResourceQueryService` 嵌套循环深度 17 + 循环内线性扫描(O(n²)) |
| **数据流/污点** | **完全没有**(`DATA_FLOWS=0`,Java schema 里根本没有这种边) |

### 关键结论(必须固化,防后人误解)

> **codebase-memory 不做污点/数据流分析。** 它无法表达"用户输入 → 流到 SQL/命令 sink"这条注入类漏洞的核心链路。
> **因此它不能替代 CodeQL 的安全套件**(`CodeQLEngine`),也不会"多发现漏洞"。
> 它的价值是**结构事实**:精准调用链 + 可达性 + 跨服务边,让 AI **判得更准、误报更少、按可达性排优先级**(对齐 ADR-0014 AI 为主引擎、ADR-0016 互证)。

### 方案选型

讨论了三个落点(对 Java 而言):

- **a. 只做非 Java**:零风险,但目标几乎全是 Java,帮助小。
- **b. Java 上作 CodeQL 备胎**:几乎零风险,仅 CodeQL 失败时顶上。
- **c. Java 上作主力,CodeQL 退备胎**:收益最大(秒级、跨服务、免 DB 构建),需实测调用链质量够喂 AI。← **用户选定**

实测已证明调用链质量可用(见上),故采纳 **c**。

### 为什么不破坏现有架构

AI 引擎早有 `CallGraphProvider` 协议 + `FallbackCallGraphProvider`(主→备,空即降级)+ `LanguageAwareCallGraphProvider`(按语言路由)。新增一个 provider 实现即可,**不改任何现有 provider / 引擎逻辑**。每层失败都降级为 `[]`,链路自愈,无需手动开关。

## 技术实现

见 FEAT-002。核心:`MemoryCallGraphProvider` 实现 `reachable_from`,子进程调 `codebase-memory-mcp cli`(index 一次缓存 + `query_graph` 按 handler 变深遍历 CALLS),Java provider 链改为 `Fallback(memory → Fallback(codeql → stub))`。

## 验证方式

- `cd backend && pytest app/tests/services/engines/test_memory_call_graph_provider.py`(17 用例,含全部降级路径)
- 真实验证:对 `aigs-security` 跑 `OidcService.validateAuthorizeRequest`,返回 5 个可达方法(含 handler 自身 + redirect_uri 校验链),`file_path`/行号正确。

## 影响范围

- 仅影响 **Java/Kotlin** 接口的 AI scope 来源;非 Java 仍走 Stub(未来一行注册可换)。
- CodeQL 安全套件(`CodeQLEngine`)**不受影响**,仍是 Java 污点分析主力。
- 新增 5 个 `MEMORY_GRAPH_*` 配置项(均有默认值,`.env` 无需改,与 `CODEQL_*` 同模式)。
