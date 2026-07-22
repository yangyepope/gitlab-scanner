# AI 复核 pass(post-process 误报过滤)

> 归属:安全扫描后处理层。决策见 [DISC-002](../changelog/DISC-002-ai-finding-review-pass.md),实现见 [FEAT-004](../changelog/FEAT-004-ai-finding-review.md)。

## 需求背景

传统 SAST 工具(Semgrep / SpotBugs / CodeQL)误报多:在 controller 层模式命中,却看不到 service 层的服务端清洗、框架默认值、校验管道等跨层缓解。本 pass 用**调用链可达性 + 对抗式反驳提示词**逐条复核这些工具 finding,给出 AI 裁决,按置信度分档处置——**纯记录不阻断,绝不删 finding**。

## 触发与开关

- 全局:`AI_FINDING_REVIEW_ENABLED`(默认 **false**,显式 opt-in)。
- Per-scan:`POST /api/v1/admin/scan` 请求体 `review: bool | None`。`true/false` 覆盖全局,`None` 回落全局。omniapi 控制台"立即扫描"勾选即可,无需重部署。
- webhook 自动扫描不带该标志 → 走全局默认。

## 范围

| 复核 | 不复核 |
|------|--------|
| Semgrep / SpotBugs+FindSecBugs / CodeQL(`AI_FINDING_REVIEW_ENGINES`) | Trivy / DependencyCheck 的 CVE(可达性非模式误判)、Trufflehog 密钥、AI 引擎自身 finding(由 scan 层 `verifier` 处理) |

## 处置规则(按置信度分档)

| AI 裁决 | 效果 |
|---------|------|
| `false_positive` @ ≥ `AI_FINDING_REVIEW_AUTOCLOSE_CONFIDENCE`(默认 high) | `status=closed`,`closed_reason=ai_false_positive`(保留行 + 裁决历史,可人工翻案) |
| `false_positive` @ 中/低置信 | 保持 open,仅附裁决(下游降权) |
| `true_positive` | 保持 open |
| LLM 失败 / 坏输出 | **不动 finding**,不写裁决 |

> `closed_reason=ai_false_positive` 与人工 `fp` **刻意区分**:`knowledge/context.py:_fetch_historical_fp_bullets` 只把 `closed_reason=="fp"` 回流成下次扫描的 HARD CONSTRAINTS,故 AI 自动关闭不构成自我强化回路。

## 数据结构

- 复用既有 `finding_verdicts` 表(`layer="post_process"`,ADR-0013 早已预留),**无 Alembic 迁移**。字段:`verdict`(true_positive/false_positive/needs_review)、`confidence`、`reasoning`、`model`、`prompt_version`、`is_current`。
- `findings.closed_reason` 新增字符串值 `ai_false_positive`(列本身无 schema 变更)。
- `ServiceChange.review_findings: bool | None`(per-scan 开关载体,不入 dedup/supersession key)。

## 流水线位置

```
engines 并发 → finding 落库 → 互证(ADR-0016)→ 【复核 pass(本功能)】→ 关闭 scan_runs
```

在 `RealScanner.__call__` 中软失败包裹(finding 已持久化,复核出错不中断扫描)。

## 实现要点

- `services/findings/review.py:FindingReviewer`。构造器复用 scanner 的 `call_graph_provider`(**同一实例,不重复建图**)+ `build_ai_client(AI_FINDING_REVIEW_MODEL)`。
- 可达性:对服务每个接口 `provider.reachable_from` 求可达方法并集;finding `(file, line)` 落在某可达方法区间内即"可达";否则给提示词加 `REACHABILITY NOTE`(反驳提示词的 "Reachability gone" 规则据此加权)。
- 复用 `engines/ai/verifier.verify_finding`(倾向反驳,含 P0/P2 业务权重),`refuted→false_positive`。
- 并发有界(`AI_FINDING_REVIEW_CONCURRENCY`);LLM 阶段无 DB session,写库在其后顺序执行。

## 配置项

| 变量 | 默认 | 说明 |
|------|------|------|
| `AI_FINDING_REVIEW_ENABLED` | false | 全局开关 |
| `AI_FINDING_REVIEW_ENGINES` | `semgrep,spotbugs,codeql` | 复核范围引擎集 |
| `AI_FINDING_REVIEW_MODEL` | `claude-sonnet-4-6` | 复核模型 |
| `AI_FINDING_REVIEW_CONCURRENCY` | 3 | 并发上限 |
| `AI_FINDING_REVIEW_AUTOCLOSE_CONFIDENCE` | high | ≥ 此置信度的 FP 才自动关闭 |

## 观测接口

`GET /api/v1/admin/finding-review-stats?service=<可选>`(X-Admin-Token)——聚合 `layer=post_process` 当前裁决:

- `total_reviewed` / `false_positive` / `true_positive` / `needs_review`
- `fp_by_confidence`(high/medium/low)、`auto_closed`(`closed_reason=ai_false_positive`)、`fp_rate`
- `by_engine`:每引擎 `{reviewed, fp, closed}`

与 `verifier-stats`(scan 层 AI 自证)互补:本端点看**工具引擎 finding** 的复核效果,用于长期观测 FP 率、校准 `AI_FINDING_REVIEW_AUTOCLOSE_CONFIDENCE`。

## 影响范围

默认关,不影响现有扫描。开启后仅对 SAST 代码类 finding 追加 `post_process` 裁决 + 高置信 FP 自动关闭;CVE/密钥/AI 自身 finding 不受影响。

## 修改记录

- 2026-07-01(FEAT-004):新建本功能与文档。
- 2026-07-02(FEAT-005):新增 `GET /admin/finding-review-stats` 观测端点(见上"观测接口"节)。
- 2026-07-02(FEAT-007):`GET /admin/findings` 与 `/findings/{id}` 响应新增 `current_verdict`(verdict/confidence/layer/reasoning),中低置信 FP 降权在控制台落地。
- 2026-07-06(FIX-008):复核 LLM 失败/无法解析时不再静默跳过——改写 `needs_review` 标记(可区分、finding 仍 open、下次扫描重判),消除静默漏判(见 [BUG-003](../bugs/BUG-003-resume-skip-silent-coverage-gap.md));`AI_FINDING_REVIEW_ENABLED` **默认改为 True**(每次扫描对 semgrep/spotbugs/codeql 跑 FP 复核)。
