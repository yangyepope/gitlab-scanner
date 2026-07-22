# 容器化 DAST 引擎:OWASP ZAP(docker.sock)

- **编号:** FEAT-036
- **日期:** 2026-07-16
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** [DISC-005](DISC-005-strix-kali-dast-integration.md)、[FEAT-034](FEAT-034-dast-nuclei-engine.md)、[FEAT-035](FEAT-035-dast-trigger-track.md)

## 需求背景

nuclei 是单二进制、直装即可(FEAT-034)。重型 DAST 工具(ZAP、sqlmap)不适合塞进扫描镜像,改为**以 sibling 容器方式经 docker.sock 运行**。本次铺好这条 docker.sock 运行轨道,并落地第一个容器化引擎 ZAP。sqlmap 之后在同轨道增量加。

功能文档:[docs/features/dast-target-scope.md](../features/dast-target-scope.md)(容器化引擎章节)。

## 讨论过程 / 关键决策

- **先 ZAP 不同时 sqlmap**:ZAP 通用 Web DAST、JSON 报告干净,正好把 docker.sock 基建铺好(tracer bullet);sqlmap 复用同轨道。
- **官方镜像不自建 Kali**:默认 `ghcr.io/zaproxy/zaproxy:stable`,镜像名配置化(`ZAP_IMAGE`)。延续 FEAT-034 的简化——官方镜像现成、比自维护 2GB Kali 干净;想换自建 arsenal 镜像改配置即可。
- **sibling 卷共享用命名卷**:sibling 容器无法 bind-mount 彼此文件系统,故用共享**命名卷** `dast-work`(scanner 挂 `/var/cache/dast`,ZAP 容器挂 `/zap/wrk`)交换报告,不用 host 路径。
- **孤儿容器清理**:杀 `docker run` 客户端不会停容器,故每次给 `--name`,超时时 `docker rm -f` 收掉,避免超时的 ZAP 继续打靶。

## 数据结构 / 数据库设计

无 DB 变更。findings 经既有 `upsert_finding`(scan_run_id=None,与 FEAT-035 一致)落库。

## 配置项

均同步 `.env.example` + `docker-compose.yml`;可调项进 `config_store`(engines)。

| 配置项 | 默认值 | 说明 |
|--------|--------|------|
| `DAST_DOCKER_BINARY` | `docker` | 容器化引擎用的 docker CLI |
| `DAST_DOCKER_NETWORK` | `""`(compose 设 `gitlab-scanner_default`)| DAST 容器加入的网络,可按服务名访问内网靶子 |
| `DAST_WORK_VOLUME` | `gitlab-scanner_dast-work` | scanner↔DAST 容器共享的命名卷 |
| `DAST_WORK_DIR` | `/var/cache/dast` | scanner 侧读报告的挂载点 |
| `ZAP_IMAGE` | `ghcr.io/zaproxy/zaproxy:stable` | ZAP 镜像 |
| `ZAP_MODE` | `baseline` | baseline(spider+被动,安全)/ full(加主动攻击) |
| `ZAP_TIMEOUT_SECONDS` | `1800` | |
| `ZAP_OPTIONAL` | `True` | 缺 docker → skipped |
| `DOCKER_GID`(compose/env)| `999` | 宿主 docker 组 GID,scanner 用户经 `group_add` 取得 sock 访问 |

## 接口列表

无新 HTTP 端点(复用 FEAT-035 的 `POST/GET dast-scan/dast-runs`)。ZapEngine 自动进 `_build_dast_engines()` 轨道。

内部:`dast/docker.py::build_docker_run_argv(...)` + `run_dast_container(argv, timeout, *, container_name)`(有界 + 孤儿清理);`dast/zap.py::ZapEngine.scan(target_url, ...)`。

## 与其他模块 / 扫描引擎的交互

- **触发**:`run_dast_scan`(FEAT-035)遍历 `_build_dast_engines()` = `[NucleiEngine, ZapEngine]`,每引擎失败隔离。
- **授权**:仍由 `resolve_dast_target`(FEAT-033)前置闸控制;ZAP 只打已授权靶子。
- **失败降级**:缺 docker→skipped、超时→timeout(容器被 force-remove)、无报告+非零→engine_error。
- **部署依赖**:需 `docker-compose.yml` 挂 `/var/run/docker.sock` + `dast-work` 卷 + `group_add: DOCKER_GID`;镜像装 `docker-ce-cli`(仅客户端)。

## 影响范围

- 基建:`app/services/dast/docker.py`(新增)
- 引擎:`app/services/dast/zap.py`(新增)、`app/services/dast/runner.py`(接入 roster)
- 配置:`app/core/config.py`、`app/services/config_store.py`、`.env.example`
- 部署:`docker-compose.yml`(sock/卷/group_add/网络)、`backend/Dockerfile`(docker-ce-cli + /var/cache/dast)
- 测试:`app/tests/services/dast/test_zap.py`(12)、`test_docker.py`(3)

## 验证方式

```bash
cd backend && pytest app/tests/services/dast/
# 全量 1221 passed,零回归
```

**部署验证(你侧,需 docker + 可达靶子)**:
1. `.env` 设 `DOCKER_GID=$(getent group docker | cut -d: -f3)`;`docker compose build scanner && docker compose up -d scanner`
2. 进容器 `docker ps` 确认 CLI 能通过 sock 访问宿主 docker
3. 服务开 DAST 授权(FEAT-033)+ 填 `dast_target_url`,`POST /admin/services/{name}/dast-scan`
4. 轮询 `dast-runs`:engines 数组应含 `{engine:"zap",...}`;`GET /admin/findings?engine=zap` 看落库
5. `docker ps -a | grep gls-dast-zap` 确认容器 `--rm` 后无残留

## 未完成(下一轮)

- sqlmap 注入验证引擎(同 docker.sock 轨道)。
- docker.sock 安全加固评估(rootless docker / socket proxy)。
- 前端 DAST 面板。
