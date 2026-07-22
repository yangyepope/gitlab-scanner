# 分级逻辑变更后旧分级不失效(resume 键未纳入逻辑版本)

- **编号:** FIX-007
- **日期:** 2026-07-06
- **状态:** 已完成
- **类型:** Bug修复
- **关联:** [BUG-003](../bugs/BUG-003-resume-skip-silent-coverage-gap.md)、功能文档 [ai-finding-review](../features/ai-finding-review.md) 同源(resume 机制)

## 需求背景 / 现象

接口 `/api/v1/i18n/webErrorCodes`(真实 i18n API)在控制台显示 `business_summary="Error-page / exception handler."`——被误标成错误页。但当前预过滤代码**已专门加了守卫**(正则只匹配类名 `ExceptionController/Handler/Advice`,不匹配方法名里的 "Error"),实测当前逻辑对它返回 `None`(交 LLM 正判)。即:**代码已修,DB 仍错**。

## 讨论过程 / 根因

`interface_risk_runs` 续跑标记按 `(service, sha, prompt_version)` 去重,而 `prompt_version` 是个**手写常量 `"v1"`,与实际分级逻辑(预过滤正则 + LLM 提示词)解耦**。于是预过滤规则改了、常量没动 → 已分级的 `(service, sha)` 在下次扫描被判为"已完成"直接跳过 → 修好的逻辑永远到不了旧数据。webErrorCodes 就是在守卫加入之前被 "v1" 分级的,之后一直续跑跳过。属 [BUG-003] 的一个实例:**resume 优化按一个不随逻辑变化的 key 去重,导致逻辑修复无法传播**。

## 技术实现(正面修复)

- `app/services/risk/classifier.py`:新增 `CLASSIFY_VERSION = f"{PROMPT_VERSION}+{fingerprint}"`,`fingerprint` = 对**分级逻辑本体**(`_ERROR_HANDLER_RE / _ERROR_PATH_RE / _INFRA_PATH_RE / _ESCALATE_RE` 的 pattern + `_SYSTEM_PROMPT`)取 sha256 前 8 位。任一规则/提示词改动 → 指纹变 → 版本变。
- `app/services/risk/classify.py`:`fetch_done_risk_classifications` 与 `record_risk_classification_attempt` 的 `prompt_version` 改用 `CLASSIFY_VERSION`(不再用裸 `PROMPT_VERSION`);清理 orphaned import。
- `app/services/risk/__init__.py`:导出 `CLASSIFY_VERSION`。
- 效果:本次版本从 `v1` → `v1+40938748`,下次扫描任一 `(service, sha)` 的旧 "v1" 分级全部失效重判,webErrorCodes 自动纠正。

## 验证方式

```bash
cd backend && pytest app/tests/services/risk/test_classify.py
```
- `test_classify_version_folds_in_logic_fingerprint`(tripwire):断言 `CLASSIFY_VERSION` 以 `PROMPT_VERSION+` 开头且含非平凡指纹,且**改任一预过滤正则会改变指纹**(防止退回裸版本号)。
- `test_risk_phase_resume_skips_done`:同版本下续跑仍正确跳过(改断言到 CLASSIFY_VERSION)。
- 全量 968 passed。
- 活体:重扫 aam-parent@23b50586 → 23 接口全部重判(旧 "v1" 失效),webErrorCodes 不再误标。
