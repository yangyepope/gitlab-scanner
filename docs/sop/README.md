# SOP(Standard Operating Procedure)

> 出事 / onboarding 时**先读这里**,再去翻 ADR 和代码。
> 每份 SOP 按 phase 拆,每 phase 固定 6 个字段(触发 / 输入 / 产物 / 退出条件 / 常见失败 & 排查 / 手工重跑)。

## 索引

| 文档 | 范围 | 形态 |
|---|---|---|
| [auto-scan-pipeline.md](auto-scan-pipeline.md) | GitLab webhook → FastAPI 自动扫描主线(本项目代码) | 8 阶段 |
| [audit-pipeline.md](audit-pipeline.md) | `/audit-*` 手工 Java 白盒审计(外部工具,默认作用于 `~/aigs-security`) | 8 阶段 |

## 什么时候要新写一份 SOP

只在以下任一情况成立时才加:

1. 已经因为同类问题花过 ≥30 分钟从 0 重建上下文
2. 有第二个人(或新 AI 会话)要接手,且代码注释 / ADR 不足以让他独立排查
3. 某条流水线有 ≥5 个 phase 且失败模式各不相同

低于上述门槛就别写——SOP 写完不维护是负资产。

## 维护规则

- SOP 是**契约**,不是叙事。一段废话超 3 行就该删。
- 改了流水线代码 → 同步改对应 SOP 的字段(尤其"产物"和"退出条件")。
- 失败模式更新:解掉一个新 bug 后,如果原因可枚举,加到对应 phase 的 "常见失败 & 排查"。
- 不要在 SOP 里写"为什么这么设计"——那是 ADR 的事。
