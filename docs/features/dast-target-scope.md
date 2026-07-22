# DAST 靶子与授权地基(dast_target_url + scope gate)

> 归属:**扫描授权前置层**(线二 DAST 的地基,先于任何 DAST 引擎)。为主动扫描提供"靶子 URL + 每项目授权"的唯一入口。
> 关联:[DISC-005](../changelog/DISC-005-strix-kali-dast-integration.md)(线二方案)、ADR-0019(多项目隔离)、FEAT-027(每项目配置覆盖)、[FEAT-033](../changelog/FEAT-033-dast-target-scope.md)。

## 需求背景

线二要补 DAST(nuclei/ZAP/sqlmap 等主动扫描)。主动扫描**真往靶子打 payload**,与本平台原有"被动 SAST、纯记录不阻断"语义根本不同,选错授权模型可能误打生产。因此在写任何 DAST 引擎前,先建两块地基:

1. **靶子 URL 从哪来**:DAST 要一个"扫描机可达的运行地址"。既有 `services.internal_url` 是集群内部标识(供跨服务 host 匹配),未必可达 —— 故**新增专用字段**,不复用,避免双轨语义。
2. **谁被允许扫**:主动攻击必须显式授权,fail-closed。授权粒度定为**每项目**(复用 FEAT-027 的 project_config 机制)。

## 数据结构 / 数据库设计

| 表 / 模型 | 字段 | 类型 | 说明 |
|-----------|------|------|------|
| `services`(`ServiceRecordRow`)| `dast_target_url` | `str \| None` | DAST 靶子 base URL,扫描机可达地址;NULL = 无靶子,gate 拒扫 |
| pydantic `Service` | `dast_target_url` | `str \| None` | 与表字段对齐(manifest/CRUD 双向映射) |

Alembic 迁移:`backend/app/db/migrations/versions/f2a9c6d4e7b1_add_services_dast_target_url.py`(加列,可空,存量回填 NULL;down_revision=`c1d2e3f4a5b6`)。migrations-match-models tripwire(FIX-005)已过。

## 配置项

均同步 `.env.example`;两者加入 `project_config_store.PER_PROJECT_KEYS`(每项目可覆盖,默认回落全局)与 `config_store._CATEGORY`(engines,供控制台编辑)。

| 配置项 | 默认值 | 说明 |
|--------|--------|------|
| `DAST_ENABLED` | `False` | DAST 主开关;默认关,新装永不误扫 |
| `DAST_SCOPE_ALLOWLIST` | `[]` | host 白名单;空=什么都不在范围内(fail-closed) |

allowlist 条目:精确 host(`staging.acme.internal`)或单个前导通配后缀(`*.staging.acme.internal`,匹配子域不匹配 apex)。

## 接口列表

无新 HTTP 端点(DAST 配置复用既有 `/admin/projects/{key}/config` per-project 覆盖 + `/admin/config` 全局;`dast_target_url` 复用既有 `/admin/projects/{key}/services` CRUD)。

核心内部契约 —— 唯一授权入口:

```python
# app/services/dast/scope.py
async def resolve_dast_target(session, *, project, service_name) -> DastScopeDecision
# DastScopeDecision(allowed: bool, base_url: str | None, reason: str)
```

三闸(全部满足才 allowed):① 项目 `DAST_ENABLED` 为真;② 服务有 `dast_target_url`;③ 该 URL host 命中项目 `DAST_SCOPE_ALLOWLIST`。任一不满足返回 `allowed=False` + 具体 `reason`(`project_disabled`/`service_not_found`/`no_target_url`/`bad_target_url`/`host_not_allowed`),供调用方落**可区分的跳过**(FIX-007「不静默跳过」)。

## 与其他模块 / 扫描引擎的交互

- **下游(下一轮)**:每个 DAST 引擎在 scan 开头调 `resolve_dast_target`;`allowed=False` → 返回 `ScanResult(status="skipped", message=decision.skip_message)`,绝不发包。
- **每项目配置**:`resolve_dast_target` 经 `project_config_store.resolve_scan_config` 取生效值(项目覆盖 else 全局),天然多项目隔离(ADR-0019)——p1 开不代表 p2 开。
- **失败行为**:fail-closed,任何缺失/异常都拒扫,不抛穿。

## DAST 引擎(FEAT-034 起)

在授权闸之上挂具体的主动扫描引擎。第一个是 **Nuclei**(`app/services/dast/nuclei.py`):

- **不走 docker.sock**:nuclei 是单 Go 二进制,由 `install-tools.sh` 直装(同 trivy/gitleaks),当普通子进程跑;docker.sock + 自建 Kali 镜像推迟到重型工具(ZAP/sqlmap)。
- **契约**:`scan(target_url, *, service_name, project) -> ScanResult`(与 SAST 的 `scan(code_root, ...)` 不同——DAST 是靶子驱动)。复用 `engines/_base` 的 runner + ScanResult;JSONL→FindingInput(severity 映射、cwe/cve 供互证、URL 进 message 而非 file_path)。
- **授权边界**:引擎假定 `target_url` 已被上游 `resolve_dast_target` 授权,自身保持薄。
- **配置**:`NUCLEI_BINARY/TIMEOUT_SECONDS/OPTIONAL/SEVERITY/TEMPLATES_DIR`(可调项 `/admin/config` 运行时可改)。

## 触发轨道 + 持久化(FEAT-035)

out-of-band 主动扫描轨道(独立于 SAST 的 parser→coordinator→RealScanner):

- **独立 `dast_runs` 表**(非 `scan_runs`):DAST 靶子驱动、无 sha/SAST 阶段,分表各自单一权威(FIX-010),避免 SAST 进度派生给 DAST 行渲染假阶段。
- **唯一编排** `run_dast_scan(session_factory, *, project, service_name)`:授权闸 → 拒绝落 `skipped` 行(带 reason,FIX-007)/ 允许则 `running` → 跑 `_build_dast_engines()`(现 = nuclei)→ `upsert_finding(scan_run_id=None)` → `completed`/`failed`(单出口收敛,FIX-006)。
- **findings 落库**:`scan_run_id=None` → 正常去重/进 findings 列表(engine=nuclei),不进 SAST 的 `finding_scan_runs`;nuclei 把 matched-at URL 放 `file_path` 让不同 URL 命中 distinct(DAST 不走 L2 归属)。
- **端点**:`POST /admin/services/{name}/dast-scan`(background task,立即 accepted)、`GET /admin/services/{name}/dast-runs`(历史)。

## 容器化 DAST 引擎(FEAT-036)

重型工具(ZAP、sqlmap)不进扫描镜像,改为**经 docker.sock 起 sibling 容器**:

- **运行基建** `dast/docker.py`:`build_docker_run_argv`(命名容器 + 共享命名卷 `-v` + `--network`)+ `run_dast_container`(有界超时,超时 `docker rm -f` 收孤儿容器——杀 `docker run` 客户端不会停容器)。
- **卷共享**:sibling 容器互相看不到文件系统,故用命名卷 `dast-work`(scanner 挂 `/var/cache/dast`,工具容器挂各自 workdir)交换报告。
- **首个引擎 ZAP**(`dast/zap.py`,engine_name=`zap`):`docker run` 官方 `ghcr.io/zaproxy/zaproxy` 跑 `zap-baseline.py`/`zap-full-scan.py` → 读 `-J` JSON → 每 alert 的每 instance 一条 FindingInput(riskcode→severity、cweid→CWE、uri→file_path 保 distinct)。`ZAP_MODE` baseline(默认,安全)/ full(主动)。
- **sqlmap 引擎**(`dast/sqlmap.py`,engine_name=`sqlmap`,FEAT-037):纯 Python **pip 直装**(非 docker,同 nuclei);`sqlmap -u url --batch --crawl --level --risk --results-file` → 解析 results CSV 每行一个确认注入点 → FindingInput(CWE-89、CRITICAL、url→file_path)。
- **部署依赖**:`docker-compose.yml` 挂 `/var/run/docker.sock` + `dast-work` 卷 + `group_add: ${DOCKER_GID}`;镜像装 `docker-ce-cli`。**docker.sock = 宿主 root 等价**,仅在跑容器化 DAST 时启用(nuclei/sqlmap 不需要)。

### 容器化 DAST 的已知约束 / 验证点(代码审查沉淀)

- **共享卷名固定**:`dast-work` 卷在 compose 里用显式 `name: gitlab-scanner_dast-work`,不受 `COMPOSE_PROJECT_NAME` 前缀影响——否则 checkout 目录名/`-p` 变了会让 scanner 传给 `docker run -v` 的卷名对不上,docker 静默新建空卷、每次扫描"0 结果"(审查 #3)。
- **UID 权限**:sibling 容器(ZAP)以自身镜像默认 uid 写报告到共享卷;scanner 以 `scanner` 用户读。镜像已 `chmod 0777 /var/cache/dast` 让任意 uid 可写(审查 #4)。**首次实机验证点**:确认 ZAP 容器能写、scanner 能读到 `zap-*.json`。
- **scope 中途撤销不停已在跑的引擎**(审查 #6,by-design):`resolve_dast_target` 只在 run 开头校验一次;之后 nuclei→zap→sqlmap 顺序跑(各最多 `*_TIMEOUT_SECONDS`)。运行中把 `DAST_ENABLED` 关掉/收窄 allowlist,不会中断已解析 `target_url` 的在跑扫描。要即时止扫需重启进程(启动对账会把 running 行收敛为 interrupted)。
- **崩溃/取消恢复**:`dast_runs` 无心跳 sweeper,靠**启动对账**(`reconcile_interrupted_dast_runs`)把残留 `running` 行收敛为 `interrupted`(FIX-009);`run_dast_scan` 捕获 `CancelledError` 收敛行(FIX-006),不留孤儿。

## 影响范围

- schema:`app/db/models.py`(ServiceRecordRow)、`app/models/service.py`(pydantic)、迁移 `versions/f2a9c6d4e7b1_*.py`
- 映射/CRUD:`app/services/project_store.py`(双向)、`app/api/routes/admin.py`(ServiceItem/Create/Update/_SERVICE_UPDATABLE/_service_item/create handler)
- 配置:`app/core/config.py`、`app/services/config_store.py`、`app/services/project_config_store.py`、`.env.example`
- gate:`app/services/dast/{__init__,scope}.py`(新增)
- 测试:`app/tests/services/dast/test_scope.py`(新增 15 例)、`app/tests/api/test_admin_projects.py`(更新 overridable keys 断言)

## 验证方式

```bash
cd backend && pytest app/tests/services/dast/ \
  app/tests/api/test_admin_projects.py \
  app/tests/db/test_migrations_match_models.py
# 全量 1180 passed
```

行为验证(部署后):`alembic upgrade head` 建出 `services.dast_target_url`;给某服务填 `dast_target_url` 且项目 `DAST_ENABLED=true` + host 入 allowlist → `resolve_dast_target` 返回 allowed;关掉开关或改 host → 拒绝且 reason 正确。

## 修改记录

| 日期 | 变更 | 关联 changelog |
|------|------|----------------|
| 2026-07-16 | sqlmap 注入引擎(pip 直装)+ 前端对接契约文档 | [FEAT-037](../changelog/FEAT-037-dast-sqlmap-engine.md) |
| 2026-07-16 | 容器化 DAST:docker.sock 基建 + ZAP 引擎(官方镜像,sibling 容器) | [FEAT-036](../changelog/FEAT-036-dast-zap-containerized.md) |
| 2026-07-16 | 触发轨道 + 持久化:dast_runs 表 + run_dast_scan + admin 端点 | [FEAT-035](../changelog/FEAT-035-dast-trigger-track.md) |
| 2026-07-16 | 挂第一个 DAST 引擎 Nuclei(直装二进制,非 docker.sock) | [FEAT-034](../changelog/FEAT-034-dast-nuclei-engine.md) |
| 2026-07-16 | 初版:dast_target_url 字段 + 每项目 DAST 授权 + scope gate | [FEAT-033](../changelog/FEAT-033-dast-target-scope.md) |
