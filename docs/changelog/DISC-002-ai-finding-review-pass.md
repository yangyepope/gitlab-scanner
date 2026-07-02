# AI 复核 pass —— 用调用链上下文过滤传统工具误报

- **编号:** DISC-002
- **日期:** 2026-07-01
- **状态:** 已完成(方案已定,已由 FEAT-004 实现)
- **类型:** 调研讨论
- **关联:** ADR-0013(finding/verdict 数据模型)、ADR-0016(跨引擎互证)、FEAT-002/003(codebase-memory 调用链)

## 需求背景

痛点:传统 SAST 工具(Semgrep / SpotBugs+FindSecBugs / CodeQL)**误报多**。典型模式——工具在 controller 层模式匹配命中(如 `@RequestBody Entity` → 猜 mass-assignment),但 service 层其实有服务端清洗/框架默认值把风险消解,工具看不到跨层缓解,报出不可利用的 finding。

现状盘点(实现前已确认):

- 数据模型**已预留**:`FindingVerdictRow.layer` 支持 `"scan" | "post_process" | "human"`,`post_process` 注释即定义为"**AI 对任意引擎 finding 的裁决**";写入 API `add_verdict(layer=...)` 已就绪。**无需 DB 迁移**。
- 现有 `engines/ai/verifier.py` 只做**对 AI 自己生成 finding 的对抗式反驳**(persist 前、`AI_ENGINE_VERIFY` 开关、`scan` 层),**不碰工具引擎 finding**。
- `add_verdict` 目前无 `post_process` 调用者 → 本 feature 是**在既有 schema 上从零建复核 pass**。
- FEAT-002/003 的 `MemoryCallGraphProvider` 已能给出"从接口 handler 可达哪些方法" → 提供**可达性信号**(finding 所在代码是否被业务入口可达)。

## 讨论过程

### 已定决策

1. **复核范围(用户定):只 SAST 代码类** —— Semgrep / SpotBugs+FindSecBugs / CodeQL。
   - **CVE 类不复核**(用户明确):Trivy / DependencyCheck 的 CVE 是"依赖是否存在漏洞版本"的事实,不是模式误判;其"是否被调用(可达性)"是另一维度,本 pass 不做。
   - Trufflehog 密钥类不复核(真/假凭据判定不属调用链上下文范畴)。
   - AI 引擎自身 finding 不复核(已由 `scan` 层 verifier 处理,避免重复)。

2. **false_positive 效果(用户定):按置信度分档**
   - **高置信 FP** → finding `status=closed`,`closed_reason=ai_false_positive`(保留行 + 裁决历史,可人工翻案)。
   - **中/低置信 FP** → 保持 `status=open`,仅记 verdict + reasoning(下游按"有 FP 裁决"降权展示/排序)。
   - `needs_review` → 保持 open,标记待人工。
   - `true_positive` → 保持 open(可作为提权信号)。
   - 分档阈值默认取 AI 自报 confidence(`high` 才自动关闭),阈值可配,首版实测校准。

3. **开关放哪(用户定):全局默认关 + API 平台 per-scan 触发**
   - 全局 `AI_FINDING_REVIEW_ENABLED` 默认 **false**(像 `AI_ENGINE_VERIFY` 一样显式 opt-in,成本可控)。
   - 用户要求"在 API 平台上有开关触发":`POST /api/v1/admin/scan` 的请求体加可选 `review: bool | None`,顺 `ServiceChange` → `RealScanner` → 复核 stage;`None` 回落全局默认。omniapi 控制台"立即扫描"加一个勾选即可开启本次复核,**无需改 env / 重部署**。
   - webhook 自动扫描不带该标志 → 走全局默认(关)。

### 设计骨架(待 FEAT 细化)

- **位置**:所有引擎跑完 + finding 落库 + ADR-0016 互证 cluster 算完之后,RealScanner 流水线新增一个 **post-process 复核 stage**(互证结果作额外信号:单引擎孤证 + AI 判 FP → 更可能真误报;跨引擎互证 + AI 判 TP → 提权)。
- **逐条复核**:对每条在范围内的 finding:
  1. 取代码上下文:finding 所在文件/行的**所属方法** + `MemoryCallGraphProvider` 给出的**是否从接口可达**(不可达 = 强 FP/降优先级信号)。
  2. 走**倾向反驳**的提示词(复用 `verifier.py` 思路:找 service 层清洗、框架默认、校验管道),而非对称的"请核实"。
  3. AI 产出结构化 `{verdict, confidence, reasoning, fix_suggestion}`。
  4. `add_verdict(layer="post_process", model, prompt_version)` 落库;按分档规则更新 finding status。
- **降级/边界**:AI 调用失败/超时/输出不合 schema → **不写 verdict、finding 原样保留**(绝不因复核失败而误关);响应取消(supersession);并发有界(`asyncio.Semaphore`);LLM 输出经 schema 校验。
- **成本控制**:模型默认 `claude-sonnet`(准);可达性预筛 + 范围限定 SAST 降低条数;开关 `AI_FINDING_REVIEW_ENABLED`,缺则整段跳过。

### 被否决 / 暂缓

- **全部工具引擎复核**:否决——CVE/密钥 FP 语义不同,成本高、价值低。
- **CVE 可达性判定**:暂缓——需为 CVE 单独设计"漏洞函数是否可达"链,复杂度另计,不在本 feature。
- **硬删除 FP finding**:否决——违背"纯记录不阻断";一律保留行 + 裁决历史,最多 `status=closed`。

## 待实现(转 FEAT)

FEAT 阶段落地:复核 pass 模块、RealScanner 接线、提示词、config 项(`AI_FINDING_REVIEW_*`)、按分档更新 status 的写入逻辑、测试(逐条裁决/高置信 FP 关闭/中低置信保 open/needs_review/范围过滤跳过 CVE/AI 失败不动 finding/取消/并发)、docs。

## 验证方式(FEAT 阶段)

- `pytest`:范围过滤(Trivy/密钥 finding 不进 pass)、分档 status 更新、AI 失败不误关、取消传播。
- 真实行为:拿一个 Java 服务实扫,对比复核前后 open finding 数与被关闭的高置信 FP,人工抽样确认无真问题被误关。
