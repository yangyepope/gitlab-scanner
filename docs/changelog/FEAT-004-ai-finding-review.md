# AI 复核 pass —— 过滤传统工具误报(post_process 裁决)

- **编号:** FEAT-004
- **日期:** 2026-07-01
- **状态:** 已完成
- **类型:** 新功能
- **关联:** DISC-002(方案决策)、FEAT-002/003(codebase-memory 调用链)、ADR-0013(finding/verdict)、ADR-0016(互证)

## 需求背景

见 [DISC-002](DISC-002-ai-finding-review-pass.md)。痛点:Semgrep / SpotBugs / CodeQL 等传统 SAST 工具误报多(controller 层模式命中,看不到 service 层缓解)。本 feature 新建一个 **post-process 复核 pass**:所有引擎跑完、finding 落库、互证算完后,用**调用链可达性 + 对抗式反驳提示词**逐条复核工具引擎的 SAST finding,写 `layer=post_process` 裁决,按置信度分档处置。

## 技术实现

### 新增

- `backend/app/services/findings/review.py` —— `FindingReviewer`。
  - `review(*, service_name, code_root, review_override)`:解析开关(override 优先,否则全局 `AI_FINDING_REVIEW_ENABLED`)→ 拉 `build_ai_context` 业务上下文 + 服务接口 + open 的 SAST finding(`engine ∈ AI_FINDING_REVIEW_ENGINES`)→ 建接口可达方法并集 → **并发**(`asyncio.Semaphore`)逐条复核 → **顺序**落库(AsyncSession 非并发安全,慢的 LLM 阶段无 session,DB 写在其后)。
  - 单条:定位 finding 所在文件的可达方法组 code bundle(不可达时取 finding ±40 行兜底,并给提示词加 `REACHABILITY NOTE`)→ 复用 `engines/ai/verifier.verify_finding`(倾向反驳)→ `refuted→false_positive` / 否则 `true_positive`。
  - 落库:`add_verdict(layer="post_process", model, prompt_version)`;**分档**:`false_positive` 且 confidence ≥ `AI_FINDING_REVIEW_AUTOCLOSE_CONFIDENCE`(默认 high)→ `close_finding(reason="ai_false_positive", by="ai_review")`;中低置信 FP / TP → 保持 open。
  - **降级**:LLM 失败/超时/坏输出 → `verify_finding` 返回 `raw=None` → 跳过、finding 原样不动。`CancelledError`(supersession)天然传播。provider 调用异常不阻断。

### 改动

- `core/config.py` + `.env.example`:新增 `AI_FINDING_REVIEW_ENABLED`(默认 false)/ `_ENGINES`(默认 `semgrep,spotbugs,codeql`)/ `_MODEL`(默认 sonnet)/ `_CONCURRENCY`(3)/ `_AUTOCLOSE_CONFIDENCE`(high)。
- `findings/writer.py`:`CloseReasonLiteral` 新增 `"ai_false_positive"` —— **与人工 `"fp"` 区分**。`knowledge/context.py:_fetch_historical_fp_bullets` 只回流 `closed_reason=="fp"`,故 AI 自动关闭**不会**形成"AI 把自己上次 FP 判定当硬约束"的自我强化回路。
- `models/service.py`:`ServiceChange` 加 `review_findings: bool | None = None`(不入 dedup/supersession key)。
- `services/scan.py`:`_build_default_engines` 顺带建 `FindingReviewer`(**复用同一 `call_graph_provider`**,不重复建图),返回 `(engines, reviewer)`;`__init__` 存 `self._reviewer`(注入 engines 时可传 reviewer);`__call__` 互证后加复核 stage(软失败,`code_root` + `sc.review_findings` 传入)。
- `api/routes/admin.py`:`POST /api/v1/admin/scan` 请求体加 `review: bool | None`,`trigger_scan` 写入 `sc.review_findings` —— omniapi 控制台"立即扫描"可 per-scan 开启,无需改 env / 重部署。

### 接口/数据结构变更

- **无 DB 迁移**:复用既有 `finding_verdicts`(`layer=post_process` 早已预留)。`closed_reason` 是字符串列,新增枚举值无需迁移。
- API:`POST /api/v1/admin/scan` 新增可选入参 `review`。

## 验证方式

```bash
cd backend
pytest app/tests/services/findings/test_review.py   # 10 passed
pytest app/tests/api/test_admin.py                  # 29 passed(含 review 透传 2 例)
pytest                                              # 885 passed(全量回归)
```

复核单测覆盖:高置信 FP 关闭(`closed_reason=ai_false_positive` + `layer=post_process` 裁决)、中置信 FP 保 open、TP 保 open、CVE/密钥引擎不进 pass、LLM 失败/坏输出不动 finding、`review_override=False` 及 `None`(回落全局默认关)为 no-op、不可达 finding 注入 `REACHABILITY NOTE`、可达 finding 无提示。admin:`review` 标志透传到 `ServiceChange`。

> **真实行为验证(待运行)**:需拿一个 Java 服务、带 `{"review": true}` 触发实扫,对比复核前后 open finding 数、被关闭的高置信 FP,人工抽样确认无真问题被误关。本步需真实 LLM(网关/API key),留待实扫。

## 影响范围

- 默认**关**,不影响现有扫描;开启后仅对 SAST 代码类 finding 追加裁决 + 高置信 FP 自动关闭。
- CVE / 密钥类、AI 引擎自身 finding 不受影响(后者由 scan 层 verifier 处理)。
- 成本:开启后每条 SAST finding 一次 LLM 调用(sonnet,`_CONCURRENCY` 有界)。
- 详见 [docs/features/ai-finding-review.md](../features/ai-finding-review.md)。
