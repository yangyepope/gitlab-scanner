# DAST 引擎:Nuclei(首个有界主动扫描)

- **编号:** FEAT-034
- **日期:** 2026-07-16
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** [DISC-005](DISC-005-strix-kali-dast-integration.md)、[FEAT-033](FEAT-033-dast-target-scope.md)

## 需求背景

线二第一个 DAST 引擎。地基(靶子字段 + 每项目授权闸)在 FEAT-033 已就位,本次接上第一个真正发包的主动扫描器 nuclei。

功能文档:[docs/features/dast-target-scope.md](../features/dast-target-scope.md)(引擎章节)。

## 讨论过程 / 关键决策

**简化:nuclei 直装二进制,不走 docker.sock。** 原 DISC-005 设想"借 strix Kali 镜像 + docker.sock 跑 DAST 工具"。但 nuclei 是单个 Go 二进制,和 trivy/gitleaks 一样可由 `install-tools.sh` 直接下载、当普通子进程跑——无需 Docker-in-Docker,省掉 docker.sock 的 root 等价风险、GID 对齐、构建期无法验证等一整摊麻烦。

因此 **docker.sock + 自建 Kali 镜像推迟到真正需要它的重型工具(ZAP / sqlmap)那一轮**,不为 nuclei 提前引入(Karpathy Simplicity First)。

## 技术实现

- **引擎**:`app/services/dast/nuclei.py::NucleiEngine`(engine_name=`nuclei`)。`scan(target_url, *, service_name, project)`:
  - argv:`nuclei -u <url> -jsonl -silent -disable-update-check [-severity ...] [-t <templates>]`;
  - 复用 `engines/_base` 的 `default_runner`(有界超时 + 进程组清理)+ `ScanResult` 信封,**绝不 raise**;
  - JSONL 逐行解析 → `FindingInput`:template-id→rule_id、severity 小写→大写映射(info 保留)、`info.classification` 取首个 cwe-id/cve-id(供 ADR-0016 互证)、matched-at 进 message + raw_output(DAST 是 URL 定位,`file_path=None` 不污染 SAST 的 L2 接口归属);
  - 失败隔离:缺二进制→skipped、超时→timeout、非零退出→engine_error、坏行跳过不致命。
- **授权边界**:引擎假定收到的 `target_url` 已被 `dast.scope.resolve_dast_target`(FEAT-033)授权——闸在上游"唯一入口"校验,引擎保持薄。
- **安装/配置**:`install-tools.sh` 加 nuclei(zip 解包 + best-effort `-update-templates`)+ 版本 pin(renovate);同步 `env.sh`、`backend/Dockerfile` ENV、`.env.example`;Settings 加 `NUCLEI_BINARY/TIMEOUT/OPTIONAL/SEVERITY/TEMPLATES_DIR`,可调项进 `config_store`(engines 分类,`/admin/config` 运行时可改)。

## 验证方式

```bash
cd backend && pytest app/tests/services/dast/
# scope 15 + nuclei 10 例;全量 1190 passed,零回归
```

行为验证(部署后,**Docker 需重建**装 nuclei):对一个已授权靶子(项目 `DAST_ENABLED=true` + host 入 allowlist + 服务填 `dast_target_url`),经 `resolve_dast_target` → `NucleiEngine.scan` 应产出 finding、`raw_output` 带 nuclei 记录、engine=`nuclei`。

## 未完成(下一轮)

- out-of-band DAST 触发轨道 + findings 持久化(scan_engine_runs / findings 落库 / run 追踪)——本轮只交付引擎单元,尚无自动调用者。
- 重型工具(ZAP/sqlmap):docker.sock 挂载 + 自建 DAST 镜像。
