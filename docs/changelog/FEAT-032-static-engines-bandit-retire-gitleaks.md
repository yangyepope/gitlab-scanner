# 静态引擎扩充:Bandit / Retire.js / Gitleaks

- **编号:** FEAT-032
- **日期:** 2026-07-16
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** —

## 需求背景

评估 [usestrix/strix](https://github.com/usestrix/strix) 的 Kali 工具集时([DISC-005](DISC-005-strix-kali-dast-integration.md)),确定"线一 · 补齐静态"先做:补上 strix 有、本平台没有的**纯静态**工具,不接 strix 本体。盘点出三处语言缺口——Python 专用 SAST、JS/Node 依赖漏洞、密钥互证第二源。

功能设计文档:[docs/features/static-engines-bandit-retire-gitleaks.md](../features/static-engines-bandit-retire-gitleaks.md)。

## 技术实现

三个 subprocess 引擎,遵循 `_base.py` 范式(有界超时、绝不 raise、`ScanResult` 信封、`engine_name` 唯一身份):

- **bandit**(`engines/bandit.py`,engine_name=`bandit`):Python AST SAST。pip 包(加进 `pyproject.toml`)。`bandit -r <dir> -f json`,退出码 `0/1` 均正常;无 `*.py` 文件守卫 → `skipped`;CWE 取 `issue_cwe.id`。
- **retire**(`engines/retire.py`,engine_name=`retire`):retire.js,已知漏洞 JS/Node 依赖(含 vendored 前端库)。npm 包(Docker 全局装 / install-tools.sh 经 npm)。**强制 `--outputpath` 写临时文件**(stdout 有命中会切 stderr,RetireJS#356);退出码 `0/13` 均正常;带 `cve_id` 供 CVE 轴互证。
- **gitleaks**(`engines/gitleaks.py`,engine_name=`gitleaks`):密钥,与 Trufflehog 互证。Go 二进制(install-tools.sh 下载)。`gitleaks dir --no-git`,**`--exit-code 0`** 把"发现密钥"与"真错误"区分开;发 `CWE-798` 与 Trufflehog 同 file:line 归组(ADR-0016)。

接线/同步点:`engines/__init__.py`(导出)、`engines/catalog.py`(`GET /admin/engines` 目录)、`scan.py`(默认引擎集)、`config_store.py`(engines/infra 分类)、`api/routes/admin.py`(类名→短名映射)、`core/config.py` + `.env.example` + `bin/env.sh`(配置)、`bin/install-tools.sh` + `backend/Dockerfile`(安装)。

## 验证方式

```bash
cd backend && pytest app/tests/services/engines/ app/tests/api/test_admin.py
# 新增 33 例;全量 1165 passed,零回归
```

行为验证(部署后):扫含 Python / vendored JS / 硬编码密钥的服务,查 `scan_engine_runs` 出现三引擎行、`findings` 有对应命中;`GET /admin/engines` 返回三条且 `binary_present` 正确。
