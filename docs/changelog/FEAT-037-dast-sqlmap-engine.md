# DAST 引擎:sqlmap(SQL 注入)

- **编号:** FEAT-037
- **日期:** 2026-07-16
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** [DISC-005](DISC-005-strix-kali-dast-integration.md)、[FEAT-035](FEAT-035-dast-trigger-track.md)、[FEAT-036](FEAT-036-dast-zap-containerized.md)

## 需求背景

DAST 第三个引擎:sqlmap 做 SQL 注入验证。补齐 nuclei(模板)+ ZAP(通用 Web)之外的针对性注入检测。

功能文档:[docs/features/dast-target-scope.md](../features/dast-target-scope.md)。

## 讨论过程 / 关键决策

**sqlmap 走 pip 直装,不走 docker.sock。** sqlmap 是纯 Python,PyPI 有 `sqlmap` 包(提供 `sqlmap` CLI),直接进扫描镜像当子进程跑即可——同 nuclei/bandit 的逻辑。ZAP 才需要 docker.sock(重型 Java + 官方镜像现成);sqlmap 没有干净的官方镜像,pip 反而最简。docker.sock 轨道(FEAT-036)不强求所有 DAST 引擎都用。

## 数据结构 / 数据库设计

无 DB 变更。findings 经 `upsert_finding`(scan_run_id=None)落库。

## 配置项

同步 `.env.example`;可调项进 `config_store`(engines)。

| 配置项 | 默认值 | 说明 |
|--------|--------|------|
| `SQLMAP_BINARY` | `sqlmap` | pip 装,在 PATH |
| `SQLMAP_TIMEOUT_SECONDS` | `1800` | |
| `SQLMAP_OPTIONAL` | `True` | 缺二进制 → skipped |
| `SQLMAP_CRAWL_DEPTH` | `2` | 端点发现爬取深度(0=仅给定 URL) |
| `SQLMAP_LEVEL` | `1` | sqlmap 测试广度 1-5 |
| `SQLMAP_RISK` | `1` | sqlmap 激进度 1-3 |

## 接口列表

无新 HTTP 端点(复用 FEAT-035 触发轨道)。内部:`dast/sqlmap.py::SqlmapEngine.scan(target_url, ...)`,engine_name=`sqlmap`,自动进 `_build_dast_engines()`。

## 与其他模块 / 扫描引擎的交互

- **触发**:`run_dast_scan` roster 现 = `[NucleiEngine, ZapEngine, SqlmapEngine]`,失败隔离。
- **授权**:仍由 `resolve_dast_target`(FEAT-033)前置。
- **输出**:`sqlmap -u <url> --batch --crawl --level --risk --results-file` → 解析 results CSV(每行一个确认注入点)→ FindingInput(CWE-89、CRITICAL、url→file_path、place/param/technique→message)。
- **失败降级**:缺二进制 skipped / 超时 timeout / 无结果+非零 engine_error / 无结果+零 = ok 空。

## 影响范围

- 引擎:`app/services/dast/sqlmap.py`(新增)、`app/services/dast/runner.py`(接入 roster)
- 依赖:`backend/pyproject.toml`(sqlmap)
- 配置:`app/core/config.py`、`app/services/config_store.py`、`.env.example`
- 测试:`app/tests/services/dast/test_sqlmap.py`(9)

## 验证方式

```bash
cd backend && pytest app/tests/services/dast/
# 全量 1229 passed,零回归
```

行为验证(部署后,镜像重建装 sqlmap):对已授权、带可注入参数的靶子触发 DAST → `dast-runs` engines 含 `{engine:"sqlmap",...}`;`GET /admin/findings?engine=sqlmap` 见 CWE-89 CRITICAL findings。

## 未完成

- docker.sock 安全加固(rootless / socket-proxy)。
- 前端 DAST 面板(本仓库无前端;对接契约见 [docs/api/dast-console-api.md](../api/dast-console-api.md))。
