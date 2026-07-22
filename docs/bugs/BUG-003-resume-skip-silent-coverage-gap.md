# 跳过/续跑/复核的静默覆盖缺口(被跳过的工作不可区分、不可重试、不随逻辑失效)

- **编号:** BUG-003
- **首次发现:** 2026-07-06
- **严重度:** 高(直接影响"会不会漏漏洞")
- **关联修复:** [FIX-007](../changelog/FIX-007-risk-classify-stale-on-logic-change.md)、[FIX-008](../changelog/FIX-008-review-silent-gap-and-enable.md)、[FIX-011](../changelog/FIX-011-ai-checkpoint-verdict-stranding.md) · **沉淀规则:** CLAUDE.md《扫描引擎(插件)》第 6 条

> 一类 bug 一份。本类 = "为省算力/省 token 的**跳过/续跑/失败短路**路径,让被跳过的工作在库里无法与'已正确完成'区分,且无法被重试或随逻辑变更失效"。三个已发生实例,防线各一。

## 现象

- 实例 A(FIX-007):预过滤守卫已修,但 `webErrorCodes` 仍显示旧误标——续跑按不随逻辑变化的 `prompt_version="v1"` 去重,修复到不了旧数据。
- 实例 B(FIX-008):#15 与 3 个同源 finding 里唯一 open 且无裁决——复核 LLM 失败时静默 `continue`,不留标记、不重试。
- 实例 C(FIX-011):~84 条 AI finding 落入 `no_verifier`——AI 断点 checkpoint 只写 finding 行、把 scan 裁决/interface 归属/run_id 留给 later 的 RealScanner 步骤;run 在两步之间挂掉后,续跑按 `ai_plan_runs.outcome='completed'` 跳过这些 plan,裁决永不写。

## 根因(架构级)

**"跳过/续跑"是一种隐式状态转移,但只记录了"成功完成",没记录"跳过原因/失败/所依据的逻辑版本"。** 于是三种本应不同的状态被压成同一种"没有记录":
1. 从未处理;2. 处理了但失败(应重试);3. 按旧逻辑处理过(逻辑已变,应重判)。
安全扫描里,这种压缩=**可能漏判真漏洞而无人知晓**(沉默即"看起来覆盖了")。

## 复发防线(Tripwire)

- **实例 A**:`app/tests/services/risk/test_classify.py::test_classify_version_folds_in_logic_fingerprint`
  —— 断言 resume 版本键内含分级逻辑指纹,改任一预过滤正则会改变版本(旧数据自动失效)。
- **实例 B**:`app/tests/services/findings/test_review.py::test_ai_error_marks_needs_review_not_silent`
  —— 断言复核失败写 `needs_review` 标记(可区分、finding 仍 open 供重判),而非静默跳过。
- **实例 C**(FIX-011):`app/tests/services/engines/test_ai_engine.py::test_checkpoint_persists_verdict_attribution_and_run_id`
  —— 断言 AI 断点 checkpoint 在**同一事务**里原子写 finding + scan 裁决 + interface 归属 + `scan_run_id`;配套 `test_scan.py::test_persisted_engine_skips_realscanner_repersist` 锁住不双写。让「plan 标 completed」真正等价于「裁决/归属已落库」。
- **通用不变量**:任何"跳过/续跑/失败短路"分支,要么落一条可区分的标记(失败/跳过原因),要么其去重键包含所依据的逻辑版本,**且续跑键覆盖的"完成"必须是完整完成——不允许把某步(如裁决落库)留在续跑边界之外**——不允许"沉默地不处理"。

## 关联规则

- CLAUDE.md《扫描引擎(插件)》第 6 条 —— 「跳过/续跑不得产生静默覆盖缺口」。

## 复发记录

| 日期 | 又发生在哪 | 防线为何没拦住 | 加强措施 |
|------|-----------|----------------|----------|
| 2026-07-07 | AI 断点续跑(FIX-011):checkpoint 标 `completed` 的 plan,其 scan 裁决/interface 归属/run_id 由**另一步**(RealScanner)写;run 在两步间挂掉 → 续跑跳过 → 永久缺裁决 | 原防线只覆盖"分级逻辑版本"(实例 A)和"复核失败标记"(实例 B),没有一条断言**续跑键所标的"完成"是完整完成**——裁决落库这步在续跑边界之外,无人守 | 把裁决/归属/run_id 收敛进 checkpoint 同一事务(FIX-011);加 tripwire 实例 C 锁住"plan completed ⟺ 裁决已落库";通用不变量补一句"续跑键覆盖的完成必须是完整完成" |
