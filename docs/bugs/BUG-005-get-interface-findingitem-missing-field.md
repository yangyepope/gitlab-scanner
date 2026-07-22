# 接口详情序列化漏传 FindingItem 必填字段(有 findings 的接口详情 500)

- **编号:** BUG-005
- **首次发现:** 2026-07-09
- **严重度:** 中(功能不可用:任何「有 findings 的接口」详情页 500;无 findings 的接口正常,故长期未被发现)
- **关联修复:** [FIX-012](../changelog/FIX-012-get-interface-findingitem-missing-field.md) · **沉淀规则:** CLAUDE.md《Pydantic v2 / 配置》第 4 条

> **这份文档存在的唯一目的:让同类 bug 不再发生。**

## 现象

`GET /api/admin/interfaces/{id}`(控制台接口详情页 / 项目理解画像编辑入口)对**挂有 findings 的接口**返回 500;经 security-platform 代理时表现为 502。日志:

```
pydantic_core.ValidationError: 1 validation error for FindingItem
last_seen_scan_run_id
  Field required [type=missing, ...]
```

## 根因(架构级)

同一个响应模型(`FindingItem`)有**多个手写构造点**,新增必填字段时只改了一部分:

- `FindingItem.last_seen_scan_run_id: int | None`(**无默认值 → 必填**,只是可为 None)。
- `list_findings`(admin.py ~258)构造 `FindingItem` 时传了该字段;
- 但 `get_interface`(admin.py ~1118)构造关联 findings 的 `FindingItem` 时**漏传**该字段 → pydantic 判定 `missing` → 500。

这是"多个 handler 各 copy 一份构造逻辑"这一类缺陷:模型契约(必填字段集)没有单一收敛的构造入口,新增字段时靠人记得同步每个手写点,漏一个就在特定数据路径(有 findings)才炸,happy path(无 findings)长期掩盖。

## 复发防线(Tripwire)

- **测试**:`backend/app/tests/api/test_admin_project_understanding.py::test_get_interface_with_findings_serializes` —— 造一个挂在接口上、`last_seen_scan_run_id` 留空的 finding,断言 `GET /interfaces/{id}` 返回 200 且带出该 finding(先红:漏传时 500;后绿:补传后 200)。原有测试只建**无 findings** 的接口,从不走 FindingItem 构造分支,故漏网。

## 关联规则

- CLAUDE.md《Pydantic v2 / 配置》第 4 条 —— 「响应模型新增/修改字段,必须同步该模型的**所有**手写构造点」。与《扫描引擎(插件)》第 5 条(身份字段在唯一入口归一化)同源:契约字段散在多处手写,必然发散;能收敛到单一构造入口最好,不能则新增字段时 grep 所有构造点逐一对齐。

## 复发记录

| 日期 | 又发生在哪 | 防线为何没拦住 | 加强措施 |
|------|-----------|----------------|----------|
| —    | 暂无      | —              | —        |
