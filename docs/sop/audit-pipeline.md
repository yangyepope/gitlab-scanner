# Audit Pipeline SOP(手工 8 阶段 Java 白盒审计)

> **范围**:`/audit-*` slash 命令驱动的手工 Java 白盒安全审计流水线。
> **⚠️ 这是一套外部工具集,不在 gitlab-scanner 这个 repo 里**。
> 实现住在用户全局 `~/.claude/commands/audit-*.md` 和 `~/.claude/agents/audit-*.md`,
> 默认运行根目录是 `/home/dreamer/aigs-security`(或参数指定的其他 Java 项目)。
> 把它的 SOP 粘到本项目是为了**一处查阅** ——
> 因为你日常会同时在 gitlab-scanner(自动)和 audit-* (手工)两条线之间切换。

> **本项目的 webhook 自动扫描主线**见 [auto-scan-pipeline.md](auto-scan-pipeline.md)。

## 每阶段 6 字段约定
| 字段 | 含义 |
|---|---|
| 触发 | slash 命令(或上游 phase 自动级联) |
| 输入 | 上一步产物(JSON 文件 / 目录) |
| 产物 | 写到哪(JSON / Excel / MD 文件) |
| 退出条件 | 成功 / 失败的判定 |
| 常见失败 & 排查 | 第一手排查方向 |
| 手工重跑 | 重跑命令 / `--fresh` 用法 |

---

## 总览(一句话流水线)

```
Phase 1 — infra-recon            (K8s 资产 / 网络 / 中间件 / 敏感信息盘点)
Phase 2 — /audit-sast            (Semgrep + Dependency-Check + Nmap)
Phase 3 — /audit-discover        (扫所有 @RestController → 01_api_list.json)
Phase 4 — /audit-classify        (5 维评分 + Claude 复核 → 02_api_classified.json + Excel)
Phase 5 — /audit-chain           (Controller→Service→Repository 调用链 → 03_call_chains.json + AI 分析)
Phase 6 — /audit-scan (前半)     (P0 接口静态规则深扫 → 04_findings/p0/*.json)
Phase 7 — /audit-scan (后半)     (Phase 6 findings + Claude 深度审计 → 04_findings/<level>/*.json)
Phase 8 — /audit-report          (导出 code-findings/<service>/SEC-YYYY-NNNN.md + git push develop)
```

**统一输出目录**:`<PROJECT_ROOT>/audit-results/current/`
**总编排者**:`~/.claude/agents/audit-orchestrator.md`(也可以手工逐 phase 跑)

---

## Phase 1 — 基础设施侦察(infra-recon)

| | |
|---|---|
| **触发** | Agent:`infra-recon`(并行启动 6 个子 Agent) |
| **输入** | K8s 集群访问 / 节点 SSH / 项目源码 |
| **产物** | `recon/{k8s-assets,tech-stack,middleware,sensitive-info,interface-counter,auth-model}.json` + Mermaid 架构图 |
| **退出条件** | 6 个子 Agent 各自产 JSON;架构图 Agent 在 6 个 JSON 都有时跑 |
| **常见失败 & 排查** | (1) kubectl 没配 → 看是否能 `kubectl get pods`;(2) Pod exec 失败 → 看 RBAC;(3) 某中间件没探测出 → 看子 Agent 描述的 ConfigMap 字段名 |
| **手工重跑** | 重跑单个子 Agent:Agent 工具直接调 `recon-k8s-assets` / `recon-middleware` 等 |

---

## Phase 2 — `/audit-sast`(SAST + 依赖 CVE + 端口扫描)

| | |
|---|---|
| **触发** | `/audit-sast` 或 `/audit-sast /path/to/project` |
| **输入** | `<PROJECT_ROOT>` (Java 项目根) |
| **产物** | `<PROJECT_ROOT>/audit-results/sast/{semgrep.json, dependency-check.json, nmap.txt}` |
| **退出条件** | 4 个子任务(Semgrep 后端、Semgrep 前端、Dep-Check、Nmap)各自产 artifact;Nmap 目标默认 `10.10.1.76` |
| **常见失败 & 排查** | (1) Semgrep timeout → 看项目大小,可能要分 module 跑;(2) Dep-Check NVD 没数据 → 看 [docs/ops/01-启停.md](../ops/01-启停.md) 的 NVD sync;(3) Nmap 目标不可达 → 网络/IP 改了 |
| **手工重跑** | `/audit-sast` 整段重跑,目前没有单子任务级别的 flag |

---

## Phase 3 — `/audit-discover`(API 发现)

| | |
|---|---|
| **触发** | `/audit-discover` 或 `/audit-discover /path/to/project` |
| **输入** | `<PROJECT_ROOT>`(扫所有 `@RestController` / `@RequestMapping`) |
| **产物** | `audit-results/current/01_api_list.json`(双层结构:service → controller → endpoints) + `.service_commits.json`(各服务 git hash,Phase 4 增量比对用) |
| **退出条件** | `01_api_list.json` 落地 + 摘要打到 stdout |
| **常见失败 & 排查** | (1) 接口数明显少 → 检查 `~/.claude/scripts/audit/api_discovery.py` 的语言/正则覆盖;(2) 某服务漏 → 看 service 目录是否在 default scan 范围 |
| **手工重跑** | 直接重跑 `/audit-discover`;Phase 4 也会按 git hash 自动判断是否要重跑 Phase 3 |

---

## Phase 4 — `/audit-classify`(API 风险分级)

| | |
|---|---|
| **触发** | `/audit-classify`(增量,自动比对 commit 变化)或 `/audit-classify --fresh` |
| **输入** | `01_api_list.json` |
| **产物** | `audit-results/current/02_api_classified.json`(每接口带 P0/P1/P2 + 5 维评分 + Claude 语义理由) + Excel 报告 |
| **退出条件** | 所有接口都有 level + reason |
| **常见失败 & 排查** | (1) Claude API 限流 → 看 token 使用;(2) 增量没生效 → 看 `.service_commits.json` 是否被外力改过;(3) Excel 报错 → 看模板文件 |
| **手工重跑** | `--fresh` 强制全量重跑 Phase 3 + 4 |

---

## Phase 5 — `/audit-chain`(调用链 + AI 分析)

| | |
|---|---|
| **触发** | `/audit-chain` 全量 / `--service X` / `--id X` / `--level P0` 等组合 |
| **输入** | `02_api_classified.json` + Java 源码 |
| **产物** | `audit-results/current/03_call_chains.json`(每接口的 Controller→Service→Repository 链 + Mapper XML SQL 提取 + Feign 跨服务节点 + `ai_analysis` 字段) |
| **退出条件** | 目标接口全部有 `chain` 字段;指定了 `--fresh` 时连 `ai_analysis` 一起覆盖 |
| **常见失败 & 排查** | (1) Mapper interface 没解到 → 看 `java-call-chain-resolver` agent 描述里的 MyBatis-Plus fallback 逻辑;(2) 跨 module 选错 impl → 看 `find_method_in_file()` + path-prefix 启发;(3) Feign 链断 → 看 `security_infra.json` 是否生成 |
| **手工重跑** | `--fresh` 强制覆盖;按 `--id` / `--service` / `--path` 缩范围重跑 |

---

## Phase 6 — `/audit-scan`(前半:静态规则深扫)

| | |
|---|---|
| **触发** | `/audit-scan --service X` / `--id X` / `--path "POST /api/..."`(**不允许全局无参数**) |
| **输入** | `02_api_classified.json` + `03_call_chains.json` + Java 源码 |
| **产物** | `audit-results/current/04_findings/<level>/*.json`(每接口一份,含静态规则命中) |
| **退出条件** | 指定的接口集合全部出 findings 文件(空 findings 也是合法终态) |
| **常见失败 & 排查** | (1) 接口没匹配上 → 看 `--id` 是否对、`--path` 的 HTTP 方法前缀有没有写;(2) Phase 5 缺数据 → `/audit-scan` 会自动透传补跑 Phase 5,看日志确认 |
| **手工重跑** | `--fresh` 清该 scope 的 Phase 5+6+7 结果重跑 |

---

## Phase 7 — `/audit-scan`(后半:AI 深度审计)

| | |
|---|---|
| **触发** | 跟 Phase 6 同一条命令,Phase 6 完后自动跑 |
| **输入** | Phase 6 静态 findings + `03_call_chains.json` + Java 源码 |
| **产物** | `04_findings/<level>/*.json` 被 AI 增补 22+ 漏洞类别(标准 OWASP Top 10 + 多租户隔离 / IAM lifecycle / HITL / NHI / Feign 内部信任 / LLM 注入 / 业务状态机) |
| **退出条件** | 每个 P0 接口都过了 `code-p0-deep-auditor` agent;P1/P2 走相应深度 |
| **常见失败 & 排查** | (1) AI 调用挂 → 看 anthropic 网关;(2) 漏掉某维度 → 看 `code-p0-deep-auditor` agent 的 22 维列表是否更新;(3) `security_infra.json` 没读 → 它必须在 Phase 7 之前生成 |
| **手工重跑** | 同 Phase 6,`--fresh` 即可 |

---

## Phase 8 — `/audit-report`(报告导出 + git push)

| | |
|---|---|
| **触发** | `/audit-report --service X`(**不允许无参数**) |
| **输入** | `04_findings/*` + 服务列表 |
| **产物** | `<PROJECT_ROOT>/code-findings/findings/<service>/SEC-YYYY-NNNN.md` 每个 finding 一份;Excel 报告刷新;git commit + push 到 `develop` 分支 |
| **退出条件** | git push 成功 + Excel 写入成功 |
| **常见失败 & 排查** | (1) git push 拒绝 → 看 `code-findings` repo 的 develop 分支保护规则;(2) MD 文件覆盖了人工编辑 → 用 `--fresh` 才会全量重建,否则增量;(3) Excel 锁 → 看是不是有人开着 |
| **手工重跑** | `--fresh` 删旧 MD + 强制重建;否则增量(只追加新 finding) |

---

## 全局快查

```bash
# 看当前审计进展(哪个 phase 跑完了)
ls -la ~/aigs-security/audit-results/current/

# 看某服务 git commit 锁定的状态(决定 Phase 4 是否要重跑)
cat ~/aigs-security/audit-results/current/.service_commits.json

# 看 P0 findings
ls ~/aigs-security/audit-results/current/04_findings/p0/
```

## 相关文档

- 各 `/audit-*` slash 命令本体:`~/.claude/commands/audit-*.md`(每个就是一份微型 SOP)
- 总编排者:`~/.claude/agents/audit-orchestrator.md`
- 深度审计 22 维列表:`~/.claude/agents/code-p0-deep-auditor.md`
