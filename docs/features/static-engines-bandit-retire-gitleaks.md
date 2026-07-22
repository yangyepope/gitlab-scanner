# 静态引擎扩充:Bandit / Retire.js / Gitleaks

> 归属:**扫描引擎(RealScanner per-service 同步流水线)**。三个新增 subprocess 引擎,补齐 Python SAST、JS 依赖漏洞、密钥互证的覆盖空白。
> 关联:[DISC-005](../changelog/DISC-005-strix-kali-dast-integration.md)(strix 评估:线一补静态)、ADR-0012 §5(引擎失败隔离)、ADR-0016(跨引擎互证)、[FEAT-032](../changelog/FEAT-032-static-engines-bandit-retire-gitleaks.md)。

## 需求背景

对照 strix 的 Kali 工具集([DISC-005](../changelog/DISC-005-strix-kali-dast-integration.md)),盘点出本平台**静态覆盖的三处语言缺口**:

- **Python SAST**:此前 Python 只有 Semgrep 泛规则,无专用检查器;
- **JS/Node 依赖漏洞**:Dependency-Check 强在 Java/Maven、Trivy 管容器,**vendored 前端 JS**(仓库里 checked-in 的老 `jquery.min.js`)无人扫;
- **密钥**:只有 Trufflehog 单源,缺互证第二源降低漏报。

用自封装 subprocess 引擎补齐(不接 strix,strix 对静态部分无额外价值)。

## 数据结构 / 数据库设计

无 DB schema 变更,无 Alembic 迁移。三引擎输出统一收敛为既有 `FindingInput`(`app/services/findings/writer.py`),经 `upsert_finding` 归一化落库。

## 配置项

均已同步 `.env.example` + `bin/env.sh` + `backend/Dockerfile`。

| 配置项 | 默认值 | 说明 |
|--------|--------|------|
| `BANDIT_BINARY` | `bandit` | pip 包,随 pyproject 装,在 PATH |
| `BANDIT_TIMEOUT_SECONDS` | `300` | 单次扫描超时 |
| `BANDIT_OPTIONAL` | `True` | 缺失/非 Python 仓 → `skipped` |
| `RETIRE_BINARY` | `retire` | npm 包(需 Node);Docker 全局装 |
| `RETIRE_TIMEOUT_SECONDS` | `300` | |
| `RETIRE_OPTIONAL` | `True` | 缺 Node / 无 JS → `skipped` |
| `GITLEAKS_BINARY` | `gitleaks` | Go 二进制,install-tools.sh 下载 |
| `GITLEAKS_TIMEOUT_SECONDS` | `600` | |
| `GITLEAKS_OPTIONAL` | `True` | 缺二进制 → `skipped` |

## 接口列表

无对外 HTTP 接口。内部契约 = 既有 `ScanEngine` Protocol:

```
async def scan(code_root: Path, *, service_name: str, sha: str | None = None, **_kw) -> ScanResult
```

每个引擎类暴露 `engine_name` 类属性(`"bandit"` / `"retire"` / `"gitleaks"`),对齐 FEAT-028 引擎身份一致性(findings.engine == scan_engine_runs == catalog)。三者均已登记进 `GET /admin/engines` 目录(`engines/catalog.py`)与 admin 的类名→短名映射(`_ENGINE_SHORT_BY_RUN_NAME`)。

## 与其他模块 / 扫描引擎的交互

- **上游**:`RealScanner._build_default_engines`(`scan.py`)把三者加入默认引擎集,与既有引擎并发跑。
- **归一化**:输出 `FindingInput` → `upsert_finding` 归一化 `cwe_id`/`file_path`(FIX-002)。
- **互证(ADR-0016)**:
  - Gitleaks 与 Trufflehog 均发 `CWE-798`,同 file:line 命中被 corroboration 归组升置信;
  - Retire.js 带 `cve_id`,与 Trivy / Dependency-Check 在 CVE 轴互证;
  - Bandit 带 CWE,与 Semgrep 的 Python 命中互证。
- **失败降级(ADR-0012 §5,绝不 raise)**:
  - 缺二进制 → `skipped`;超时 → `timeout`;非预期退出码 / 坏 JSON → `engine_error`;
  - Bandit 无 `*.py`、Retire 无 JS → `skipped`(省掉整棵树的 walk);
  - 退出码语义:Bandit `0/1` 均正常;Retire `0/13` 均正常;Gitleaks 用 `--exit-code 0` 把"发现密钥"与"真错误"区分开(默认 1 会把两者混为一谈)。
- **输出捕获坑**:Retire.js `--outputformat json` 在有命中时会把 stdout 切到 stderr(RetireJS#356),故**强制 `--outputpath` 写临时文件**读取,不靠 stdout;Gitleaks 同样写 `--report-path` 临时文件。

## 影响范围

- 引擎实现:`backend/app/services/engines/{bandit,retire,gitleaks}.py`(新增)
- 导出/接线:`engines/__init__.py`、`engines/catalog.py`、`services/scan.py`、`services/config_store.py`、`api/routes/admin.py`
- 配置:`backend/app/core/config.py`、`.env.example`、`bin/env.sh`
- 安装/部署:`backend/pyproject.toml`(bandit)、`bin/install-tools.sh`(gitleaks 下载 + retire npm)、`backend/Dockerfile`(retire 全局装 + env)
- 测试:`backend/app/tests/services/engines/test_{bandit,retire,gitleaks}.py`(新增 33 例)

## 验证方式

```bash
cd backend && pytest app/tests/services/engines/test_bandit.py \
  app/tests/services/engines/test_retire.py \
  app/tests/services/engines/test_gitleaks.py \
  app/tests/services/engines/test_catalog.py \
  app/tests/api/test_admin.py
# 全量:1165 passed(基线 1109 + 新增 + 复用)
```

实际行为验证(部署后):对一个含 `*.py` / vendored JS / 硬编码密钥的服务触发扫描,查 `scan_engine_runs` 出现 `bandit`/`retire`/`gitleaks` 行、`findings` 有对应 engine 命中;`GET /admin/engines` 返回三条新引擎且 `binary_present` 正确。

## 修改记录

| 日期 | 变更 | 关联 changelog |
|------|------|----------------|
| 2026-07-16 | 初版:新增 bandit / retire / gitleaks 三个静态引擎 | [FEAT-032](../changelog/FEAT-032-static-engines-bandit-retire-gitleaks.md) |
