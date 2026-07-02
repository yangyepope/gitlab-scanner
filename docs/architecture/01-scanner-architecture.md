# 扫描器架构图（Phase 1 实际实现）

> 这张图描述的是 **已经写完的代码** 的内部结构，不是规划。
>
> 想看规划方向（含 Phase 2 之后的模块），参考 [02-target-system-topology.md](02-target-system-topology.md) 和 ADRs。

---

## 一、组件分层

```mermaid
flowchart TB
    subgraph CLIENT["GitLab"]
        GL[("GitLab Server<br/>Webhook 推送")]
    end

    subgraph API["① API 层 (app/api)"]
        WH[POST /api/webhook]
        HZ[GET /healthz<br/>GET /api/healthz]
        DEPS["deps.py<br/>CoordinatorDep / ManifestDep<br/>WebhookSecretDep"]
    end

    subgraph SVC["② 服务层 (app/services)"]
        PARSER["parser.py<br/>GitLab JSON → ChangeEvent"]
        MAPPER["mapper.py<br/>ChangeEvent → ServiceChange[]"]
        COORD["coordinator.py<br/>调度 + 去重 + 超越"]
        MANIFEST["manifest.py<br/>ServiceGroupManifest"]
        LOADER["manifest_loader.py<br/>YAML → Manifest"]
    end

    subgraph MODELS["③ 数据模型 (app/models)"]
        EVENT["event.py<br/>ChangeEvent"]
        SCAN["scan.py<br/>ScanTask / ScanStatus"]
        SVCM["service.py<br/>Service / ServiceGroup<br/>ServiceChange"]
    end

    subgraph CORE["④ 核心 (app/core)"]
        CFG["config.py<br/>Settings (pydantic-settings)"]
        LOG["logging.py"]
    end

    subgraph SCAN_FN["⑤ Scanner (可插拔)"]
        MOCK["_default_mock_scanner<br/>(只打 log)"]
        REAL["（Phase 2 真扫描器）"]
    end

    GL -->|HTTP POST| WH
    WH --> DEPS
    DEPS --> COORD
    DEPS --> MANIFEST

    WH --> PARSER
    PARSER --> EVENT
    WH --> MAPPER
    MAPPER --> MANIFEST
    MAPPER --> SVCM
    WH --> COORD
    COORD --> SCAN
    COORD --> SCAN_FN
    SCAN_FN -.Phase 2 替换.-> REAL

    LOADER --> MANIFEST

    CFG -.读取 env / .env.-> WH
    LOG -.格式化日志.-> COORD

    HZ --> MANIFEST
```

---

## 二、模块依赖（有向图）

```mermaid
flowchart LR
    main[main.py<br/>create_app] --> api_main[api/main.py]
    main --> health_r[api/routes/health]
    main --> coord[services/coordinator]
    main --> manifest[services/manifest]
    main --> loader[services/manifest_loader]
    main --> config[core/config]
    main --> logging[core/logging]

    api_main --> webhook_r[api/routes/webhook]
    api_main --> health_r

    webhook_r --> deps[api/deps]
    webhook_r --> parser[services/parser]
    webhook_r --> mapper[services/mapper]

    deps --> coord
    deps --> manifest

    parser --> models_event[models/event]
    mapper --> manifest
    mapper --> models_event
    mapper --> models_svc[models/service]
    coord --> models_scan[models/scan]
    coord --> models_svc

    loader --> manifest
    loader --> models_svc

    manifest --> models_svc

    models_svc --> models_event
    models_scan --> models_svc

    classDef route fill:#dbeafe,stroke:#3b82f6
    classDef service fill:#dcfce7,stroke:#10b981
    classDef model fill:#fef3c7,stroke:#f59e0b
    classDef core fill:#fce7f3,stroke:#ec4899

    class webhook_r,health_r,api_main,deps,main route
    class parser,mapper,coord,manifest,loader service
    class models_event,models_scan,models_svc model
    class config,logging core
```

**没有环依赖**：模型层不依赖服务层，服务层之间也保持单向（mapper 用 manifest，但不反向；coordinator 不用 mapper）。

---

## 三、应用启动流程

```mermaid
sequenceDiagram
    autonumber
    participant SHELL as Shell / Docker
    participant UVI as uvicorn
    participant MAIN as app.main
    participant CFG as core.config
    participant LOAD as manifest_loader
    participant FA as FastAPI

    SHELL->>UVI: uvicorn app.main:app
    UVI->>MAIN: import module
    MAIN->>CFG: Settings() 实例化
    Note over CFG: 读 env + .env 文件
    MAIN->>MAIN: setup_logging(LOG_LEVEL)

    Note over MAIN: 模块级 `app = create_app()`
    MAIN->>MAIN: create_app()
    alt MANIFEST_PATH 已设
        MAIN->>LOAD: load_manifest(path)
        LOAD-->>MAIN: ServiceGroupManifest
    else 未设
        MAIN->>MAIN: 空 manifest + warn
    end

    MAIN->>MAIN: manifest.validate_layout()
    Note over MAIN: 路径冲突在此时拒绝

    alt WEBHOOK_SECRET 未设
        MAIN->>MAIN: logger.warning(<br/>"DISABLED — NEVER deploy this way")
    end

    MAIN->>FA: new FastAPI(...)
    MAIN->>FA: app.state.coordinator = ScanCoordinator(scanner)
    MAIN->>FA: app.state.manifest = manifest
    MAIN->>FA: app.state.webhook_secret = secret
    MAIN->>FA: include_router(api_router, prefix="/api")
    MAIN->>FA: include_router(health_router)
    MAIN-->>UVI: app instance
    UVI->>FA: 开始接收 HTTP
```

---

## 四、模块职责单一对照（每个模块只做一件事）

| 模块 | 唯一职责 | 输入 | 输出 | 副作用 |
|------|---------|------|------|--------|
| `parser.py` | 把 GitLab JSON 翻译成 ChangeEvent | dict | ChangeEvent | 无（纯函数）|
| `mapper.py` | 决定哪些 Service 被这次变动影响 | ChangeEvent + Manifest | list[ServiceChange] | 无（纯函数）|
| `manifest.py` | 容纳清单 + 查询 + 校验 | YAML / 直接构造 | 查询结果 | 无 |
| `manifest_loader.py` | 把 YAML 文件读成 Manifest | 文件路径 | Manifest | 文件 IO |
| `coordinator.py` | 任务去重 + 超越 + 异步调度 | ServiceChange | ScanTask | 起 asyncio.Task，调 ScannerFn |
| `webhook.py` (route) | HTTP 入口 + token 校验 + 编排前 4 步 | HTTP request | JSON 响应 | 用 deps 调上面的模块 |
| `health.py` (route) | 健康检查 | - | {"status":"ok",...} | 无 |

---

## 五、状态与存储

**Phase 1 全部数据在内存中**：

| 数据 | 存哪 | 重启后 |
|------|------|--------|
| ServiceGroupManifest | `app.state.manifest`，启动时从 YAML 加载 | 重新加载 |
| ScanTask 历史 | `ScanCoordinator._history`（list）| 丢失 |
| Dedup 集 | `ScanCoordinator._seen_dedup`（set）| 丢失 |
| 正在跑的 asyncio.Task | `ScanCoordinator._active_by_key`（dict）| 丢失 |
| Webhook Secret | `app.state.webhook_secret`，启动时读 env | 重新读 |

**Phase 2 之后引入 PostgreSQL，但 Phase 1 没碰**。

---

## 六、配置面

```mermaid
flowchart LR
    ENV[.env / 环境变量] --> CFG[Settings]
    CFG --> WS["WEBHOOK_SECRET<br/>（可选；空 = 关校验）"]
    CFG --> GT["GITLAB_URL<br/>GITLAB_ACCESS_TOKEN<br/>（Phase 2 才用）"]
    CFG --> MP[MANIFEST_PATH<br/>YAML 路径]
    CFG --> SRV["HOST / PORT / LOG_LEVEL"]

    WS --> APP[create_app]
    MP --> APP
    SRV --> UVI[uvicorn]
```

支持配置的来源（优先级从高到低）：

1. shell 环境变量（`WEBHOOK_SECRET=xxx python ...`）
2. `.env` 文件（cwd 下）
3. Settings 类的默认值

---

## 七、关键不变量（invariants）

代码层强制保证的：

```
1. dedup_key 唯一性：(service.name, after_sha) → 至多扫一次
2. supersession_key 不变性：同 (service, ref) 或 (service, mr_iid) 永远只有一个 RUNNING task
3. main 分支推送：supersession_key = None，绕过超越逻辑，必定跑完
4. 服务组清单 path_in_repo 互不嵌套（同 repo 内），启动时校验
5. ScanTask 状态机：QUEUED → RUNNING → {COMPLETED | CANCELLED | FAILED | DEDUPED}
6. ScannerFn 协议：必须响应 asyncio.CancelledError 并清理资源
7. webhook handler 永远在 100ms 内回 200/4xx（不阻塞 GitLab）
```

---

## 八、相关文档

- [STATUS.md](../STATUS.md) — 完成度快照
- [运行时流程图](03-runtime-flows.md) — 各种事件的详细 sequence 图
- [目标系统拓扑](02-target-system-topology.md) — 被扫描系统长什么样
- [ADR 0001~0008](../adr/) — 设计决策记录
- [SETUP.md](../SETUP.md) — 怎么接到 GitLab
