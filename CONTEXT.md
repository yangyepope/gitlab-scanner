# 项目术语表 (Glossary)

> 这是一个 GitLab 集成的安全扫描平台。术语在这里**只定义概念**，不写实现细节（实现细节看 ADR 或 architecture 文档）。

---

## 接口 (Interface / API Endpoint)

一个**对外可被调用的入口点**。包括但不限于：

- HTTP REST 接口（如 `POST /api/users`）
- gRPC 方法
- MQ 消费者
- 内部 RPC 入口

每个接口在代码里对应一个**入口方法**（如 Spring 的 `UserController.create`）。

> 注：Phase 1 还没有"接口提取"模块，但概念已锁定，Phase 2 会用到。

## 入口点 (Entry Point)

接口在代码中的**起始方法**，即扫描器追污点流的起点。

## 调用链 (Call Chain)

从一个**接口入口点**出发，按方法调用关系递归向下展开的所有可达代码路径。

- **同服务调用链**：在单个服务（同一 JVM 进程）内的方法调用
- **跨服务调用链**：调用穿越服务边界（HTTP/gRPC/MQ）

## 可达代码 (Reachable Code)

某个接口的调用链上**所有被涉及到的代码**。

## 扫描基准 (Scan Basis)

本项目的核心设计决定（ADR-0005）：**以接口为扫描基准**（不是文件、模块、项目）。

---

## 服务 (Service)

一个**独立运行的进程单元**。Phase 1 数据模型字段：

- `name`：服务标识（如 `sts`）
- `repo_url`：git 仓库 URL
- `ref`：分支或 tag
- `path_in_repo`：仓库内子路径（多 repo 为 `"."`，monorepo 为子目录）
- `language` / `framework`
- `service_type`：`service` 或 `library`
- `internal_url`：服务间通信用的内部 URL（如 `http://authz-svc`）

> 服务的代码位置由 `(repo_url, ref, path_in_repo)` 三元组统一描述，无论多 repo / monorepo / 混合布局。

## 项目 (Project)

**多项目隔离的最高边界**(FEAT-024)。一个项目 = 一个团队的整片服务,**跨多个 git 仓库**(如 `aigs-middleground` = 11 个互调仓库 = 1 个项目)。

- 一个项目**下辖多个服务**,每个服务一个 git 仓库(或 monorepo 子路径)。
- **跨服务分析(Feign / 跨仓调用)在项目内照常做**;**项目之间互不分析、互不共享数据**——隔离边界是项目,不是仓库。
- 一个项目**下辖多个服务/仓库**;**一个仓库(`repo_url`)只能归一个项目**(不可跨项目,保证 webhook 按 repo 路由无歧义)。
- 每个服务属于且仅属于一个项目;webhook 按 `repo_url` 路由到服务后归属其所在项目。
- 用稳定 `key`(slug)标识。**无 default 项目**:首次导入时每个 manifest 组 = 一个项目(key=组名,如 `aigs-middleground`),存量数据按组名归属(FEAT-026)。

## 服务组 (Service Group)

一组**互相通信、共同构成一个系统**的服务的集合。

> 多项目化后(FEAT-024),**跨服务追踪的边界上移为「项目」**:项目内所有服务可跨服务追踪,跨项目不追。服务组退化为项目内的可选子分组(展示用)。

## 模块 (Module)

代码组织单位（Maven module / npm package）。**模块 ≠ 服务**：一个服务可能由多个模块组成。

---

## 服务组清单 (Service Group Manifest)

工具内部维护的"哪些服务属于哪个组、各自代码在哪、对外暴露了什么"的活数据。

Phase 1 三层结构：

- **静态层**：services 列表（来自 YAML / 未来的 GitLab API 发现）
- **动态层**：interfaces[] + outbound_calls[]（Phase 2 实现，运行时从代码提取）
- **派生层**：cross_service_links（Phase 2 实现，由动态层计算）

Phase 1 只实现了静态层。

## 接口清单 (Interface Inventory)

一个服务**对外提供的所有接口列表**。Phase 1 未实现，Phase 2 工作。

## 出站调用 (Outbound Call)

一个服务**主动调用其他服务**时的 HTTP/gRPC 客户端调用。Phase 1 未实现。

## 跨服务调用 (Cross-Service Call)

调用方和被调用方运行在不同进程的情况。Semgrep / CodeQL 默认不会跨服务边界追污点流，需要**桥接机制**（服务组清单 + 静态分析）。

---

## ChangeEvent

GitLab 一次 webhook 事件**归一化后**的对象。下游所有模块只看 ChangeEvent，不接触 GitLab 原始 JSON。包含 event_type / repo_url / ref / after_sha / changed_files / mr_iid / actor 等字段。

## ServiceChange

一次 ChangeEvent **映射到某个服务**后的子任务。是协调器和 Scanner 的工作单元。

```
1 个 ChangeEvent  ──→  mapper  ──→  N 个 ServiceChange
   (一次 git push)              (受影响的每个服务一个)
```

## ScanTask

协调器（ScanCoordinator）视角的"一次扫描任务"。带状态机：

```
QUEUED → RUNNING → COMPLETED / CANCELLED / FAILED
                 ↘ DEDUPED（直接从 QUEUED 转到 DEDUPED，跳过 RUNNING）
```

## 去重键 (dedup_key)

`f"{service.name}@{after_sha}"`。**同服务 + 同 commit** 在工具运行期间只扫一次。

> 注意：用 `service.name` 而不是 `repo_url`，所以 monorepo 里同 SHA 不同服务**不**算重复。

## 超越键 (supersession_key)

任务调度的分组键：

- main 分支 push → `None`（绕过超越，永远跑完）
- MR 事件 → `f"mr:{service.name}#{mr_iid}"`
- 其他分支 push → `f"branch:{service.name}@{ref}"`

同 key 上有正在跑的任务时，新事件 → 取消旧的，跑新的。

---

## 主规则集 (Master Rules)

`data/master_rules.json` 中的 2,038 条 SAST 规则。Semgrep + CodeQL 合并去重而来。Phase 1 还没用上，Phase 2 接 Scanner 时用。

## 概念卡片 (Concept Cards)

`master_rules.json` 中的 333 张 CWE 知识卡（挂 ZAP/Burp/AWVS 的 DAST 描述）。**Phase 1 不使用**（DAST 资料），预留给 Phase 2。

---

## Scanner / ScannerFn

可插拔的"扫描一个 ServiceChange"的实现。在 Phase 1 是 `_default_mock_scanner`（只打 log），Phase 2 会替换为接入 Semgrep / CodeQL / AI 的真扫描器。

接口契约：

```python
async def scanner(sc: ServiceChange) -> None: ...
# MUST 响应 asyncio.CancelledError
# MUST 清理临时资源（子进程、文件、HTTP 连接）
```

---

## Webhook Secret

由扫描器和 GitLab 共享的随机字符串，用 `X-Gitlab-Token` HTTP header 传递，验证 webhook 来源。

> 校验用 `hmac.compare_digest`（防时序攻击），不是裸 `!=`。

## GitLab Access Token

扫描器**主动调 GitLab API** 用的令牌。推荐 **Group Access Token**（不绑人，能跨 group 内所有 project）。

Scope: `read_api` + `read_repository`。Role: `Reporter`（只读）。

---

## 相关文档

- 设计决策 → [docs/adr/](docs/adr/)
- 架构图 → [docs/architecture/](docs/architecture/)
- 完成度快照 → [docs/STATUS.md](docs/STATUS.md)
- GitLab 接入指南 → [docs/SETUP.md](docs/SETUP.md)
