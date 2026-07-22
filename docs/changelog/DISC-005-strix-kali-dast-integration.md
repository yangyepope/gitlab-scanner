# 引入 strix 的 Kali 军火库补齐 DAST 能力(分层集成)

- **编号:** DISC-005
- **日期:** 2026-07-16
- **状态:** 进行中(方案已定,待实现)
- **类型:** 调研讨论
- **关联 PR / Issue:** —

## 需求背景

平台当前只有被动 SAST(semgrep / trivy / trufflehog / dependency-check / codeql / spotbugs + AIEngine),链路是
`webhook → 拉源码 → 静态扫`,**没有任何 DAST / 主动探测能力**,也没有"把改动服务当活靶子打"的一步。

评估开源项目 [usestrix/strix](https://github.com/usestrix/strix)(Apache-2.0,AI 自主渗透)能否补齐这块,
以及能否作为"引擎"接进现有流水线。前提条件已具备:**活靶子(运行中的服务 URL)已多**。

## 讨论过程

### 1. 重合度盘点

- **AI 安全分析层重合 ~70%**:strix 核心是 LLM 读代码找漏洞,和本平台 `AIEngine`(ADR-0014,Claude 双 pass)同质。
- **DAST / 利用验证重合 0%**:这是 strix 真正补短板处,也是本平台完全缺失的能力。

### 2. strix 内置的传统工具(核对 `containers/Dockerfile`,基于 Kali)

| 类别 | 工具 | 对本平台 |
|---|---|---|
| SAST/密钥(已有) | semgrep、trivy、trufflehog | 重复 |
| SAST/密钥(没有,纯静态) | bandit、gitleaks、retire.js、eslint/jshint、ast-grep、tree-sitter | 有价值,但自封装比接 strix 便宜 |
| DAST/网络/侦察(没有,需活靶子) | nmap、naabu、nuclei、sqlmap、ZAP、wapiti、ffuf、dirsearch、arjun、gospider、katana、subfinder、httpx、wafw00f、interactsh、Caido、jwt_tool、agent-browser/chromium | strix 工具大头(~20),全部要活靶子 |

**关键**:这些工具在 strix 里**没有被模块化成"引擎"**——只是装在 Kali 镜像里,靠 LLM agent 通过 `shell` 工具在沙箱内自主调用(`strix/tools/` 里只有 shell/proxy/browser/reporting 等 agent 能力)。所以无法"挑一个 nuclei 引擎"抠出来;要么端走整包,要么只拿镜像自己封装。

### 3. Kali 那块可拆成两层

1. **镜像层**:`containers/Dockerfile` + `docker-entrypoint.sh` + `strix/tools/proxy/caido_api.py`。Kali + 全套工具 + Caido 代理 sidecar。`docker build` 即得。
2. **驱动层**:`strix/runtime`(docker-py 起沙箱)+ `agents` SDK + `tools/shell`。LLM agent 在容器内自主跑工具、Caido 抓包、串利用链。

### 4. 方案对比与决策

方案收敛为两条独立主线:

- **线一 · 补齐静态(SAST)**:把 strix 有、本平台没有的**纯静态**工具(bandit / gitleaks / retire.js 等)自己按 `_base.py` 范式封成新引擎,**不接 strix**(strix 对静态部分无额外价值)。进现有同步流水线,风险低、纯增量,先做。
- **线二 · 补齐 Kali(DAST)**:**借 strix 的 Kali 镜像 + 自己写有界引擎**(输入 `target_url`,`docker run` 跑指定工具如 nuclei/ZAP,解析成 `FindingRow`)。契合现有架构,LLM 成本 0,走带外轨道。

**关于 strix 的"自主 agent"(暂不做)**:即一个跑在 Kali 沙箱里的 LLM 循环——LLM 自己决定每步跑哪个工具、串利用链、`create_agent` 拆多 agent 协作(Graph of Agents),最终产出**真实 PoC 验证**。不选它的原因:① 时长/成本不可控,进不了"有界并发 + 纯记录不阻断"的同步链路;② 其自主分析层与已有 `AIEngine`(Claude 双 pass)重叠;③ 真正独有价值是 PoC 验证,但代价是整包 DinD + agent 循环。**定位:线二(有界引擎)跑顺、活靶子 scope 授权成熟后,再考虑对少数 P0/P1 高危接口叠它做"深度验证"的可选带外增强——非主链路,本期不实现。**

### 5. 三个绕不开的前置(与 A/B 无关)

1. **接口 → 活靶子 URL 映射**:现有数据是源码基准(`ServiceChange → code_root`),DAST 要 `service/interface → base_url` 的新数据结构 + 扫描机网络可达。
2. **docker.sock**:scanner 在容器内,起 Kali 容器需挂 `/var/run/docker.sock`(sibling 容器),权限面待评估。
3. **主动攻击 scope 授权**:sqlmap/nuclei 真往靶子打 payload,与"纯记录不阻断"的被动语义不同。**必须每靶子 allowlist**,禁止误打生产。

## 技术实现(分层落地计划,待逐项开 FEAT-)

> 以下为路线,不是承诺;每步单独开 FEAT- 变更日志 + `docs/features/` 功能文档。

**线一 · 补齐静态(先做,低风险纯增量)**
- 自封装静态引擎:**bandit**(Python SAST)、**gitleaks**(密钥)、**retire.js**(JS 依赖)等,遵循 `_base.py`(有界超时、绝不 raise、`ScanResult` 信封、`engine_name` 唯一守 FEAT-028)。
- 二进制装进 `bin/install-tools.sh`,各自 `*_OPTIONAL` 缺失降级 `skipped`。
- 直接进现有同步流水线 `_build_default_engines`。

**线二前置(P0,DAST 共用)**
- ✅ **[FEAT-033]** 靶子 URL:新增 `services.dast_target_url`(不复用 internal_url,避免双轨),同步 pydantic/CRUD/迁移。
- ✅ **[FEAT-033]** 每项目授权闸:`DAST_ENABLED` + `DAST_SCOPE_ALLOWLIST`(每项目可覆盖,fail-closed)+ 唯一入口 `dast.scope.resolve_dast_target`(三闸,拒绝带可区分 reason)。参考 webhook `compare_digest` 的"下沉到唯一入口"原则。
- ⏳ `docker.sock` 挂载 + 权限评估:**推迟**到重型工具(ZAP/sqlmap)那一轮。nuclei 用直装二进制绕开(见下)。

**线二 · 补齐 Kali(有界 DAST 引擎)**
- ✅ **[FEAT-034]** Nuclei:第一个 DAST 引擎。**决策变更**——nuclei 是单 Go 二进制,直接 `install-tools.sh` 装、当子进程跑,**不走 docker.sock / Kali 镜像**(省 root 等价风险 + 无法验证的构建期依赖)。经授权闸后 `scan(target_url)` → JSONL → FindingInput(cwe/cve 供互证)。
- ✅ **[FEAT-036]** docker.sock 运行基建(`dast/docker.py`:命名容器 + 共享命名卷 + 超时 `docker rm -f` 孤儿清理)。compose 挂 sock + `dast-work` 卷 + `group_add: DOCKER_GID`,镜像装 `docker-ce-cli`。
- ✅ **[FEAT-036]** ZAP 容器化引擎:官方 `zaproxy` 镜像 baseline/full 扫描 → JSON alerts → FindingInput。接入 DAST roster。
- ✅ **[FEAT-037]** sqlmap 注入引擎:pip 直装(纯 Python,非 docker),`sqlmap --crawl --results-file` → CSV 注入点 → CWE-89 CRITICAL findings。接入 DAST roster。
- ⏳ 前端 DAST 面板:本仓库无前端;对接契约见 [docs/api/dast-console-api.md](../api/dast-console-api.md)。
- ⏳ docker.sock 安全加固(rootless / socket-proxy)。
- ✅ **[FEAT-035]** out-of-band DAST 触发轨道 + 持久化:独立 `dast_runs` 表(不复用 scan_runs)、`run_dast_scan` 编排(授权→引擎→findings 落库 scan_run_id=None)、admin `POST dast-scan`(background)+ `GET dast-runs`。
- 用 strix `containers/Dockerfile` 构建自有镜像 `gitlab-scanner-dast:kali`(纳入本仓构建,不依赖上游 tag)。
- 扩展引擎契约:现有 `ScanEngine.scan(code_root, ...)` 之外增加 DAST 引擎类型(输入 `target_url`),或在 Protocol 增列可选 `target_url`。
- 首批封装高价值有界工具:**nuclei**(模板扫)、**ZAP baseline**(被动/基线),`docker run` 该镜像执行,超时受控,输出归一化为 `FindingRow`。
- 走带外异步轨道触发(不进 per-service 同步流水线),结果异步回写。

**可选深度层(本期不实现)**
- strix 自主 agent:线二成熟 + scope 授权成熟后,对少数 P0/P1 高危接口做带外"深度验证"(自主利用链 + 真实 PoC)。独立 LLM 预算、时长上限、对齐 scan_runs 状态机。

## 验证方式

本文档为方案讨论,无代码改动。实现阶段每步验证:

```bash
# 前置/引擎实现后
cd backend && pytest app/tests/services/engines/
# 镜像构建
docker build -f containers/dast/Dockerfile -t gitlab-scanner-dast:kali .
# 端到端:对测试靶子跑一次 nuclei 引擎,查 findings 落库
```
