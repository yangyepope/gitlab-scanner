# 主规则集来源 = master_rules.json

## Status

Accepted

## Context

早期版本的规则在 `rules/*.yaml` 里手写，约 400 条，存在三个问题：

1. **无权威依据**：规则全部 AI 直接生成，没有 CWE 标注，没有 OWASP 映射
2. **可信度无法核查**：被问"这条规则的依据是什么"无法回答
3. **覆盖盲点未知**：不知道哪些类型的漏洞还没建规则

为了让工具的 finding 工业级可信，规则必须有**权威来源**。

## Decision

放弃 AI 自创规则，**统一以 `data/master_rules.json` 作为规则集来源**：

- `master_rules.json` 由 Semgrep 1689 条 + CodeQL 821 条合并去重而来，共 2,038 条 SAST 规则
- 每条规则带 `primary_cwe` / `owasp_top10_2021` / `descriptions` / `references` / `primary_sources`
- 完全可追溯：每条规则的 `primary_sources` 字段指向 Semgrep / CodeQL 原始规则路径

废弃决策：

- **旧 `rules/*.yaml`** 全部废弃（删除）
- 项目特定规则（NHI / 多租户 等不在 Semgrep/CodeQL 覆盖范围内的）不再走 yaml，改走 AI 后处理阶段的"业务规则补扫"模块

规则使用形态：作为"规则卡片"喂给 AI Agent，包含 `id / name / primary_cwe / all_cwes / owasp_top10_2021 / primary_language / languages / technology / severity / descriptions / references / primary_sources` 字段。

**不接入** `concept_cards`（DAST 来源资料），见 ADR-0002。

## Consequences

- 每条 finding 可挂权威 ID（如 RULE-0356 → CodeQL `java/concatenated-sql-query`）
- 规则集不语言锁定（2038 条覆盖 28 种语言），工具天然多语言
- 项目特定规则要在 AI 后处理阶段单独处理，不能在主规则集里加
- master_rules 由独立工具线（`scripts/merge/build_master_rules.py`）维护，扫描器只消费不修改
