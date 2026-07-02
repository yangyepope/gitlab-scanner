# Phase 1 范围 = 纯 SAST，DAST 推到 Phase 2

## Status

Accepted

## Context

工具的最终形态会同时包含 SAST（静态代码扫描）和 DAST（动态运行时扫描），但两者工程量、技术栈、数据来源差异巨大。如果一上来同时做，范围太大、迭代慢、决策互相干扰。

## Decision

**Phase 1 只做 SAST**。明确剔除以下内容到 Phase 2：

- DAST 执行器（按规则真发请求验证漏洞）
- 动态规则集（ZAP / Burp / AWVS 的 DAST 规则）
- 运行时插桩、运行时流量监控
- 漏洞动态验证回路
- `master_rules.json` 中 `concept_cards`（333 张，DAST 来源资料）—— Phase 1 不接入

Phase 1 内可保留与 DAST 兼容的设计接口（如数据模型字段），但**不为 DAST 提前实现钩子**。

## Consequences

- 设计聚焦：所有讨论默认在 SAST 上下文里
- 数据模型不强行加 DAST 字段（如 `payload_hint` 作为 SAST 输出的文本提示保留，但不消费）
- Phase 2 接入时作为 orchestrator 之后的新模块（如 `verifier`），不破坏 Phase 1 现有模块
- 报告中标注"SAST-only"，让使用者知道还没经过运行时验证
