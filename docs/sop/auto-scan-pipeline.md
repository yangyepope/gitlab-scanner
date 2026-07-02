# Auto-Scan Pipeline SOP

> **范围**:GitLab webhook(或 `POST /admin/scan`)触发的自动扫描主线,代码住在 [backend/app/services/scan.py](../../backend/app/services/scan.py) 的 `RealScanner.__call__`。
> **不在范围**:手工触发的 `audit-*` 8 阶段流水线,见 [audit-pipeline.md](audit-pipeline.md)。

## 每阶段 6 字段约定
| 字段 | 含义 |
|---|---|
| 触发 | 什么触发它(自动 / 手工) |
| 输入 | 期望的上游产物(DB 表 / 文件 / 内存对象) |
| 产物 | 写到哪(DB 表 / 报告路径 / 内存) |
| 退出条件 | 成功 / 软失败 / 硬失败的判定 |
| 常见失败 & 排查 | grep 关键字 + 第一手排查方向 |
| 手工重跑 | 单 phase 重跑命令 / 重置语句 |

---

## 总览(一句话流水线)

```
webhook / POST /admin/scan
  → 1. Resume Setup        (open scan_runs row)
  → 2. Source Fetch        (git clone via SourceFetcher)
  → 3. Interface Extraction (regex extractors + LLM gap-fill → upsert interfaces/feign)
  → 4. Dependency Analysis (missing SNAPSHOT + GitLab artifact discovery)  ── soft-failure
  → 5. Knowledge Ingest    (service docs → knowledge_* tables)             ── soft-failure
  → 6. Risk Classification (LLM classify每个 interface)                     ── soft-failure
  → 7. Scan Engines        (Semgrep / Trivy / Trufflehog / DepCheck / CodeQL / SpotBugs / AI Sonnet [/ AI Opus])
  → 8. Corroboration & Close (cross-engine 聚合 + mark scan_runs.status=completed)
```

> **断点续跑**:每个 phase 完成后写 `scan_runs.phases_completed[phase] = now()`,引擎完成后写 `engines_completed[engine_name]`。container 挂了重启,同一 `(service, sha)` 自动 resume。AIEngine 内部还有 per-plan `ai_plan_runs` 表,粒度更细。

---

## Phase 1 — Resume Setup

| | |
|---|---|
| **触发** | 自动:`RealScanner.__call__` 首行 |
| **输入** | `(service_name, sha)` |
| **产物** | `scan_runs` 表 1 行;返回 `ResumeState(run_id, is_resumed, engines_completed, phases_completed)` |
| **退出条件** | 软失败:DB 不通时 `resume=None`,后续 phase 跳过所有 checkpoint 写,正常往下走 |
| **常见失败 & 排查** | DB 连不上 → `grep "scan resume: failed to open run row"` → 看 `gitlab-scanner-db` 健康 |
| **手工重跑** | 不需要单独重跑;清掉旧 row 强制全新跑:`DELETE FROM scan_runs WHERE service_name='X' AND sha='abc...'` |

---

## Phase 2 — Source Fetch

| | |
|---|---|
| **触发** | 自动:Phase 1 完成后 |
| **输入** | `ServiceChange.event.after_sha` + `ServiceChange.service.repo_url` |
| **产物** | `code_root: Path` — 本地解出的服务代码目录(`data/source-cache/<service>/<sha>/`,具体路径取决于 SourceFetcher 实现) |
| **退出条件** | 硬失败:fetch 失败抛 `OSError` / `GitError`,整个 scan 中止 |
| **常见失败 & 排查** | GitLab 网络/token 问题 → `grep "scan start" → 没有后续 "scan extract+write done"` → 看 `GITLAB_URL` / `GITLAB_ACCESS_TOKEN` |
| **手工重跑** | 删本地 cache 强制重拉:`rm -rf data/source-cache/<service>/<sha>/` 然后 `POST /admin/scan` |

---

## Phase 3 — Interface Extraction

| | |
|---|---|
| **触发** | 自动:Phase 2 完成后 |
| **输入** | `code_root` + `service.language`(可选,作为 detect 的 tiebreaker) |
| **产物** | DB:`service_interfaces` + `feign_interfaces` + `feign_methods`(insert / update / delete-stale 三种动作) |
| **退出条件** | 硬失败:extractor 抛异常即中止(`backend/app/services/scan.py:264-267` 注释强调 extractor crash 是 programming bug,必须冒泡)。LLM gap-fill 软失败,异常被吞,继续用纯 regex 结果 |
| **常见失败 & 排查** | (1) 接口数量异常少 → `grep "has detected languages with no extractor"` 查 unsupported 语言;(2) LLM gap-fill 失败 → `grep "LLM extraction gap-fill failed"`;(3) 落库失败 → `grep "extract+write" → 没有则看 SQLAlchemyError` |
| **手工重跑** | 整段是幂等 upsert,直接 `POST /admin/scan` 即可;只想看抽取结果不落库,跑 [scripts/smoke_scan.py](../../backend/scripts/smoke_scan.py) |

---

## Phase 4 — Dependency Analysis

| | |
|---|---|
| **触发** | 自动:Phase 3 完成后。Layer 2(GitLab artifact discovery)仅在 Layer 1 发现 missing + 配了 `GITLAB_ACCESS_TOKEN` 时跑 |
| **输入** | `code_root`(扫 `pom.xml` 找 missing SNAPSHOT) |
| **产物** | 内存 `dep_report`(不落库),仅在日志里 WARNING 一行 `"missing SNAPSHOT: groupId:artifactId @ version, producer repo: ..."` |
| **退出条件** | 全软失败:`analyze_missing_snapshots` 异常被吞、`ArtifactDiscovery` 异常被吞,scan 继续 |
| **常见失败 & 排查** | (1) 报 missing 但其实有 → 看 [docs/adr/](../adr/) 里 dependency-analyzer 相关 ADR;(2) producer 找不到 → 看 `GITLAB_DISCOVERY_GROUP` 是否覆盖了目标 group;(3) discovery 慢 → 看 `grep "artifact discovery"` 时间戳 |
| **手工重跑** | 没有独立入口,跟随 Phase 3 一起跑。要单测分析逻辑用 `backend/app/services/dependency_analyzer.py` 的 unit test |

---

## Phase 5 — Knowledge Ingest

| | |
|---|---|
| **触发** | 自动:**必须在 engines 之前**(`scan.py:389-394` 注释强调原因) |
| **输入** | `code_root`(读 `CLAUDE.md` / README / docs/ 里的业务文档候选) + `service_name` + `sha` |
| **产物** | DB:`knowledge_convention` + `knowledge_candidate` + `knowledge_ai_kept` 三类。返回 `KnowledgeIngestReport(convention_count, candidate_count, ai_context_count)` |
| **退出条件** | 软失败:`(OSError, SQLAlchemyError)` 被吞,日志 ERROR,scan 继续;`scan_runs.phases_completed["knowledge"]` 不写,下次同 SHA 会重做 |
| **常见失败 & 排查** | (1) AI 引擎没 context → `grep "scan knowledge ingest failed"`;(2) AI 提到的文档没收进来 → 看 `KnowledgeIngestor` 的 candidate 选择规则 |
| **手工重跑** | 整段幂等。要单独重跑这一段,只能改代码临时跳过其他 phase,或者删 `scan_runs` 行让全流程重来 |

---

## Phase 6 — Interface Risk Classification

| | |
|---|---|
| **触发** | 自动:Phase 5 完成后。受 `INTERFACE_RISK_CLASSIFY_ENABLED` 环境变量开关控制 |
| **输入** | `code_root` + DB 里 Phase 3 产生的 `service_interfaces` rows |
| **产物** | 给 `service_interfaces` 行更新 `risk_level` / `sensitivity` / `op_type` / `business_summary` 字段;LLM 调用历史落 `interface_risk_runs` 表(per-interface resume 用) |
| **退出条件** | 软失败:`(OSError, SQLAlchemyError)` 被吞;engines 会在没有 `risk_level` 的情况下继续跑(AI engine prompt 不会优先化高风险) |
| **常见失败 & 排查** | (1) `risk_level` 为空 → `grep "risk classification disabled"` 或 `grep "risk classification failed"`;(2) 调用次数异常多 → 检查 `interface_risk_runs` 是不是被清掉了导致 resume 失效 |
| **手工重跑** | 删 `interface_risk_runs` 中对应 `(service, sha)` 的行 → `POST /admin/scan` 即可 |

---

## Phase 7 — Scan Engines

| | |
|---|---|
| **触发** | 自动:Phase 6 完成后。串行跑(`for engine in self._engines`),不并行——CPU-bound subprocess 收益有限,串行让日志可读 |
| **输入** | `code_root` + `service_name` + `sha` + `tech_stack`(从 `Service.language/framework` 算出来) |
| **产物** | 每个 engine 输出 `ScanResult(status, findings, message)`,findings 落 `findings` 表 + N:M link 到 `service_interfaces` 表(`finding_interfaces` 表)。`engines_completed[engine_name]` 写到 `scan_runs` |
| **退出条件** | 每个 engine 独立失败隔离(ADR-0012 §5):engine 抛异常 → 日志 ERROR,跳过其 findings,继续下一个 engine。`scan_runs.status` 不因单个 engine 失败而 fail |
| **常见失败 & 排查** | 默认 engines 列表(`scan.py:171-209`):`SemgrepEngine` / `TrivyEngine` / `TrufflehogEngine` / `DependencyCheckEngine` / `CodeQLEngine` / `SpotBugsEngine` / `AIEngine(ai_sonnet)` / `AIEngine(ai_opus)`(`AI_ENGINE_DUAL_PASS=true` 时)。逐个排查:<br>• `grep "scan engine SemgrepEngine"` → 看 status<br>• CodeQL 报 `codeql binary missing` → 看 `CODEQL_OPTIONAL` env<br>• SpotBugs 报 compile fail → 看 `JavaBuildRunner` 日志,非 Java repo 应该 skip<br>• AIEngine 慢 → 看 `ai_plan_runs` 表 per-plan 状态;NVD/AI token 限流看 `anthropic_gateway`(memory 里有现况说明) |
| **手工重跑** | 重跑单个 engine:把 `scan_runs.engines_completed` 列表里对应名字删掉,`POST /admin/scan` 同 SHA 即只跑那一个。AIEngine 还有 per-plan resume,改 `ai_plan_runs.status` 即可 |

---

## Phase 8 — Corroboration & Close

| | |
|---|---|
| **触发** | 自动:所有 engines 跑完后 |
| **产物** | `finding_groups` 表(同 file/line/CWE 被 ≥2 engine 命中的 findings 聚合成 group);`scan_runs.status = 'completed'` |
| **输入** | DB 里 `findings` 表里所有 `service_name=X` 的行 |
| **退出条件** | 软失败:corroborate 异常被吞,findings 已经写好,不影响最终结果;run 仍会被 `close_run` 标记为 completed |
| **常见失败 & 排查** | (1) `finding_groups` 表为空 → `grep "scan corroboration"`;(2) `scan_runs.status` 一直是 `running` → `grep "failed to close run"` 看 SQLAlchemyError |
| **手工重跑** | 只重跑 corroboration:跑 `python -c "from app.services.findings.corroborate import corroborate; ..."`;或者全 scan 重来 |

---

## 全局排查命令

```bash
# 看当前所有 in-flight scan
docker exec gitlab-scanner-db psql -U scanner -c \
  "SELECT id, service_name, sha, status, resume_count, started_at FROM scan_runs WHERE status='running';"

# 看某 scan 跑到第几个 phase / engine
docker exec gitlab-scanner-db psql -U scanner -c \
  "SELECT phases_completed, engines_completed FROM scan_runs WHERE id=<run_id>;"

# 强制 resume(crash 后)
docker compose restart scanner   # 自动 resume,无需触发 webhook
# 然后 POST /admin/scan 同 (service, sha) 即接着跑

# 强制重头跑某个 (service, sha)
docker exec gitlab-scanner-db psql -U scanner -c \
  "DELETE FROM scan_runs WHERE service_name='X' AND sha='abc...';"
# 然后 POST /admin/scan
```

## 相关文档

- ADR-0012 — engine 失败隔离原则
- ADR-0015 — extractor dispatch / AI dual pass / call-graph 分发
- ADR-0016 — cross-engine corroboration
- [docs/ops/01-启停.md](../ops/01-启停.md) — container 启停 / 日志
- [docs/changelog/](../changelog/) — 历次 phase 修改的来龙去脉
