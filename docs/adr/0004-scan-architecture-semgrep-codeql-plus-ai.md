# 扫描架构 = Semgrep + CodeQL 引擎 + AI 后处理

## Status

Accepted

**多次修订**:
- "AI 不直接扫源码"条款 → [ADR-0012](0012-multi-engine-scan-architecture.md) 已修订
- AI 升为主引擎 → [ADR-0014](0014-ai-as-primary-scan-engine.md)
- AI 扫描升级为 per-interface scope → [ADR-0015](0015-final-scan-architecture.md)

其余架构决策（Semgrep + CodeQL 为基础、AI 后处理、不自建 CPG）仍然有效。

## Context

「AI 驱动安全测试」这个项目定位里，AI 的角色需要明确。有四种典型路径：

1. **AI 直接读源码** —— 简单但模糊，AI 易漏易幻觉
2. **自建 CPG（Joern 等）+ AI 在图上查询** —— 精致但工程量极高，master_rules 帮不上忙
3. **Semgrep + CodeQL 当扫描引擎 + AI 后处理** —— 让每个组件做它擅长的事
4. **混合（CPG + Semgrep + AI）** —— 最强但工程量翻倍

`master_rules.json` 本身就是 Semgrep + CodeQL 规则合并的产物，这两个工具内部有成熟的 CPG/污点流引擎。重新造一遍 CPG 是浪费。

## Decision

**Phase 1 架构 = Semgrep + CodeQL 作为 SAST 扫描引擎 + AI 在后处理阶段介入**，分两层：

```
扫描引擎层（确定性，机器擅长）：
  Semgrep —— 多语言、模式匹配、快、轻
  CodeQL  —— 同语言深度污点流、跨模块追踪
  AI 业务规则补扫 —— 项目特定规则（如 NHI / 多租户）

AI 后处理层（语义理解，AI 擅长）：
  ① 去重 / 合并（跨引擎、跨语言）
  ② 误报过滤（看代码上下文判定真假）
  ③ 跨服务攻击链识别
  ④ 修复建议生成（结合具体代码）
```

明确**不做**的事：

- 不自建 CPG/图数据库
- 不让 AI 充当扫描器本身（AI 不直接对源码做 SAST 检测）
- master_rules 不翻译成图查询语言

## Consequences

- 检测准确性靠 Semgrep + CodeQL 的工业级引擎保证
- AI token 主要花在"评审"而不是"扫描"，成本可控
- master_rules 自然匹配——它本来就是这俩工具的元数据封装
- finding 自带权威规则 ID，可追溯
- 接入新语言成本低：只需要 Semgrep + CodeQL 支持该语言
- 跨语言、跨服务的漏洞链路必须靠 AI 后处理合成（引擎本身不会跨语言）
- 业务特定规则（项目独有）走 AI 业务规则补扫，不进主规则集
