# Phase 1 完成情况快照

> 最后更新：2026-06-13
>
> 本文档归档：**GitLab 变动感知 + 服务映射 + 任务调度** 这一阶段（也即 Phase 1 的"上游接入"部分）已完成的能力、代码、测试、决策。
>
> 阅读顺序：本文档 → [架构图](architecture/01-scanner-architecture.md) → [运行时流程图](architecture/03-runtime-flows.md)。

---

## 一、能力矩阵

| 能力 | 状态 | 实现位置 |
|------|------|---------|
| GitLab Webhook 接收 + Token 校验 + 快速 ACK | ✅ | `app/api/routes/webhook.py` |
| Push 事件解析 → ChangeEvent | ✅ | `app/services/parser.py` |
| Merge Request 事件解析 → ChangeEvent（含 approval 等子事件正确归类）| ✅ | `app/services/parser.py` |
| 服务组清单数据模型（Service / ServiceGroup / ServiceGroupManifest）| ✅ | `app/models/service.py`、`app/services/manifest.py` |
| YAML 加载清单 + Layout 校验 | ✅ | `app/services/manifest_loader.py` |
| 服务映射（ChangeEvent → ServiceChange[]）| ✅ | `app/services/mapper.py` |
| 三种代码布局支持（多 repo / monorepo / 混合）| ✅ | 由 `(repo_url, path_in_repo)` 二元组统一抽象 |
| 任务调度（去重 / 超越 / main 不取消）| ✅ | `app/services/coordinator.py` |
| Mock Scanner（替代真扫描器）| ✅ | `app/main.py:_default_mock_scanner` |
| 健康检查（/healthz + /api/healthz）| ✅ | `app/api/routes/health.py` |
| pydantic-settings 配置 + .env 加载 | ✅ | `app/core/config.py` |
| 项目可 Docker 化部署 | ✅ | `backend/Dockerfile` + `docker-compose.yml` |

---

## 二、文件清单

### 源码（25 个 Python 文件，约 870 行）

```
backend/
├── pyproject.toml                    项目元信息 + 依赖（含 console_script）
├── Dockerfile                        非 root + healthcheck
├── README.md                         backend 内部说明
└── app/
    ├── __init__.py                   版本号
    ├── main.py                       create_app() factory + uvicorn 入口
    ├── api/
    │   ├── deps.py                   CoordinatorDep / ManifestDep / WebhookSecretDep
    │   ├── main.py                   api_router 聚合
    │   └── routes/
    │       ├── health.py             /healthz
    │       └── webhook.py            /webhook（核心路径）
    ├── core/
    │   ├── config.py                 Settings 类（pydantic-settings）
    │   └── logging.py                统一日志格式
    ├── models/
    │   ├── event.py                  ChangeEvent
    │   ├── scan.py                   ScanTask / ScanStatus
    │   └── service.py                Service / ServiceGroup / ServiceChange / ServiceType
    └── services/
        ├── parser.py                 GitLab JSON → ChangeEvent（纯函数）
        ├── mapper.py                 ChangeEvent → ServiceChange[]（纯函数）
        ├── coordinator.py            ScanCoordinator（任务调度）
        ├── manifest.py               ServiceGroupManifest + 校验
        └── manifest_loader.py        YAML → ServiceGroupManifest
```

### 测试（52 个用例，全过）

```
backend/app/tests/
├── conftest.py                       共享 fixture：make_service_change / tracking_scanner
├── api/
│   └── test_webhook.py               11 个端到端测试
└── services/
    ├── test_parser.py                15 个：push / MR / approval / 异常路径
    ├── test_mapper.py                12 个：三种布局 + 边界
    ├── test_coordinator.py           7 个：dedup / supersession / main / monorepo 关键
    └── test_manifest_loader.py       7 个：YAML 加载 + 校验 + 拒绝 typo
```

### 文档

```
docs/
├── STATUS.md                         👈 本文件
├── SETUP.md                          GitLab 接入使用指南
├── adr/
│   ├── 0001-support-both-multirepo-and-monorepo-layouts.md   通用化决策
│   ├── 0002-phase-1-scope-sast-only.md                       Phase 1 = 纯 SAST
│   ├── 0003-master-rules-as-rule-source.md                   主规则集 = master_rules.json
│   ├── 0004-scan-architecture-semgrep-codeql-plus-ai.md      引擎选型
│   ├── 0005-scan-by-api-interface.md                         扫描以 API 接口为基准
│   ├── 0006-cross-service-tracking-via-manifest.md           跨服务追踪 = 服务组清单 + 静态分析
│   ├── 0007-manifest-initialization-strategy.md              清单初始化分布局
│   └── 0008-scan-task-supersession-and-dedup.md              任务超越 + 去重
├── architecture/
│   ├── 01-scanner-architecture.md    扫描器内部架构图
│   ├── 02-target-system-topology.md  目标系统拓扑（三种布局）
│   └── 03-runtime-flows.md           运行时详细流程图
├── cwe_merge_stats.md                规则库 CWE 合并统计
└── master_rules_overview.md          master_rules.json 整体说明
```

### 配置 / 部署

```
.env.example                          所有支持的环境变量
.gitignore                            Python 标准 + 项目特定
docker-compose.yml                    一键 Docker 启动
examples/manifest.yml                 aigs/middleground/* 真实示例（11 个服务）
scripts/dev_curl.sh                   本地 curl 端到端验证脚本
README.md                             项目门户
CONTEXT.md                            术语表
```

---

## 三、已锁定的关键决策（按 ADR）

| ADR | 决策摘要 |
|-----|---------|
| 0001 | 服务用 `(repo_url, ref, path_in_repo)` 三元组定位，统一支持多 repo / monorepo / 混合 |
| 0002 | Phase 1 = 纯 SAST，DAST 和 concept_cards 留到 Phase 2 |
| 0003 | 规则源用 `master_rules.json` 的 2,038 条 SAST 规则；废弃旧 `rules/*.yaml` |
| 0004 | 扫描架构 = Semgrep + CodeQL 引擎层 + AI 后处理层；不自建 CPG |
| 0005 | 扫描以 API 接口为基准（入口点 + 沿调用链追踪 + 按接口组织报告）|
| 0006 | 跨服务追踪 = 服务组清单 + 静态分析（不依赖运行时流量数据）|
| 0007 | 清单初始化分布局：多 repo 走 GitLab API，monorepo 走 `.scanner.yml`/自动探测/Web UI，混合并用 |
| 0008 | 任务超越（supersession）+ 去重；main 分支永不取消 |

---

## 四、本阶段最关键的 6 个数据流概念

| 概念 | 定义 | 主要载体 |
|------|------|---------|
| **ChangeEvent** | GitLab 一次事件归一化后的对象 | `app/models/event.py` |
| **ServiceChange** | 一次 ChangeEvent **映射到某个服务** 后的子任务 | `app/models/service.py` |
| **ServiceGroupManifest** | 工具内部"哪些服务属于同组、各自代码住在哪、对外说啥"的活数据 | `app/services/manifest.py` |
| **ScanTask** | 协调器视角的"一次扫描任务"，含完整状态机 | `app/models/scan.py` |
| **ScannerFn (Protocol)** | "怎么扫一个 ServiceChange" 的可替换接口（当前是 mock）| `app/services/coordinator.py` |
| **dedup_key / supersession_key** | 任务去重和超越的索引键，**按服务名而非 repo_url** 算 | `ServiceChange` 的派生属性 |

详见 [CONTEXT.md](../CONTEXT.md)。

---

## 五、运行时验证清单

可以现场跑：

```bash
# 1. 跑全部测试
cd backend && python3 -m pytest      # 期望：52 passed

# 2. 起服务
cd backend
WEBHOOK_SECRET=test-secret-123 \
MANIFEST_PATH=../examples/manifest.yml \
uvicorn app.main:app --host 0.0.0.0 --port 8000

# 3. 验证健康
curl http://localhost:8000/healthz
# 期望：{"status":"ok","services_loaded":11}

# 4. 模拟 webhook
bash scripts/dev_curl.sh
# 期望：5 个 case 全部按设计行为
```

---

## 六、Phase 1 没做完的部分（Phase 2 起点）

| 模块 | 当前状态 | Phase 2 要做的 |
|------|---------|--------------|
| **源码拉取** | 未实现（编排器拿不到代码）| 用 `Group Access Token` 调 GitLab API，按 `(repo_url, ref, path_in_repo)` 拉到本地缓存 |
| **MR 文件清单 Enrichment** | 当前返回 deferred | 调 `GET /merge_requests/:iid/changes` 填充 `changed_files`，重新走 mapper 流程 |
| **真扫描器** | Mock 只打 log | 接入 Semgrep + CodeQL 适配器 |
| **AI 后处理** | 未实现 | 去重 / 误报过滤 / 攻击链 / 修复建议 |
| **持久化** | 全内存 | PostgreSQL 存 ScanTask 历史 + 服务组清单 |
| **接口/调用提取** | 未实现 | 每语言/框架的 extractor |
| **跨服务桥接** | 未实现 | URL 字面量 → 目标接口匹配，写入 `cross_service_links` |
| **结果上报 sink** | 未实现 | 推到流量采集平台 / 通知系统 |

---

## 七、生产部署前剩余的工程项

虽然功能可跑，**接入真实生产 GitLab 之前**还要做：

- [ ] 设置 `WEBHOOK_SECRET`（启动时若未设会大字告警，但不阻止启动）
- [ ] 设置 `GITLAB_ACCESS_TOKEN`（Group Access Token，scope: `read_api` + `read_repository`）
- [ ] 把真实服务清单写进 `manifest.yml`
- [ ] 在 GitLab Group → Webhooks 配置目标 URL + Secret + 只勾 `Push events` 和 `Merge request events`
- [ ] 部署到 GitLab 能访问到的服务器（参考 SETUP.md 的方式 B/C）
- [ ] 监控 `webhook accepted` / `MOCK SCAN` 日志频率，确认接入正常

详见 [SETUP.md](SETUP.md)。
