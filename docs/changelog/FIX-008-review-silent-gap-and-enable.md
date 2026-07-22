# AI 复核静默漏判 + 默认开启复核

- **编号:** FIX-008
- **日期:** 2026-07-06
- **状态:** 已完成
- **类型:** Bug修复
- **关联:** [BUG-003](../bugs/BUG-003-resume-skip-silent-coverage-gap.md)、功能文档 [ai-finding-review](../features/ai-finding-review.md)

## 需求背景 / 现象

错误页接口 `/500` 下挂着 1 条 open 的 semgrep finding(#15,`unrestricted-request-mapping`),而它 3 个完全同源的兄弟(#14/16/17,同规则同文件相邻行)都被 AI 复核**高置信判为误报关闭**了。#15 却 open 且**无任何裁决行**——静默漏判。

## 讨论过程 / 根因

两个叠加原因:
1. **静默缺口**:`review.py::_persist` 里,当 `_review_one` 返回 `None`(LLM 校验出错 / 输出无法解析,`result.raw is None`)时,只 `skipped_error += 1; continue`——**不落任何裁决行**。于是"复核过但失败"与"从没复核过"在库里无法区分,且该 finding 保持 open、无标记、复核关掉后再不重判。#15 就是 07-01 那次它的 LLM 调用失败 → 静默跳过。属 [BUG-003]:**被跳过的工作没留下可区分、可重试的标记**。
2. **复核默认关闭**:`AI_FINDING_REVIEW_ENABLED=False`,所以新扫描的 semgrep/spotbugs/codeql 根本不过 FP 过滤 → 噪音积压。

## 技术实现(正面修复)

- `app/services/findings/review.py`:`_review_one` 返回 `None` 时,改为写一条 `verdict="needs_review"`(confidence=low,`layer=post_process`,`is_current`)裁决标记,**不关闭** finding。效果:①与"从未复核"可区分;②finding 保持 open → 下次复核(选 `status=='open'`)自动重判 → 瞬时失败自愈;③`needs_review` 是已存在的 `VerdictLiteral` 值,不撑爆下游 stats/前端。
- `app/core/config.py` + `.env.example`:`AI_FINDING_REVIEW_ENABLED` 默认 `True`(每次扫描对 semgrep/spotbugs/codeql 跑 FP 复核;CVE/密钥引擎仍不复核;admin `/scan` 的 `review` 标志可 per-scan 覆盖)。

> 过滤铁律(同步到前端设计):隐藏 finding **只认每条的显式高置信 FP 裁决**,只隐藏不删除、可切换;open/`needs_review`/未判一律显示。**永不**按接口/规则/路径一刀切——否则会把 #15 这类漏判连同真漏洞一起埋掉。

## 验证方式

```bash
cd backend && pytest app/tests/services/findings/test_review.py
```
- `test_ai_error_marks_needs_review_not_silent` / `test_unparseable_output_marks_needs_review`(tripwire):LLM 失败 → 写 `needs_review` 标记且 finding 仍 open(先红后绿,防退回静默 skip)。
- `test_override_none_falls_back_to_global_default_on`:复核默认开启,override=None 时也跑。
- 全量 968 passed。
- 活体:复核开启后重扫 aam-parent@23b50586 → #15 拿到裁决(不再 open 无标记)。
