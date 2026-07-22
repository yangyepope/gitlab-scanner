# Bug 知识库(防复发)

> **目的:让同类 bug 不再发生。** 一类 bug 一条,提炼「根因模式 → 复发防线(tripwire)→ 关联规则」。
> 新增:复制 [_TEMPLATE.md](_TEMPLATE.md) 为 `BUG-{编号}-{描述}.md`,并在下方索引追加一行。

## 与 `docs/changelog/FIX-` 的分工(勿混用)

| | `docs/changelog/FIX-XXX` | `docs/bugs/BUG-XXX`(本目录) |
|---|---|---|
| 粒度 | **一次修复**(事件) | **一类 bug**(模式) |
| 内容 | 现象 / 改了哪些文件 / 怎么验证 | 根因(架构级)/ 复发防线 / 关联规则 |
| 生命周期 | 写完即封存 | 长期维护,复发时回来追加 |
| 必含 | 验证命令 | **至少一条可执行 tripwire** |

一次 bug 修复通常**两份都写**:FIX 记录过程,BUG 沉淀防线。若新 bug 与已有 BUG 同根因,不新建 BUG,在其《复发记录》追加。

## 索引

<!-- 一行一条:编号 + 标题链接 + 一句话根因 + 防线类型 -->

| 编号 | 标题 | 根因一句话 | 防线 |
|------|------|-----------|------|
| [BUG-001](BUG-001-model-table-missing-from-migrations.md) | 模型声明了表却没进迁移史 | create_all 与 Alembic 两条建表路径不对账,漏表静默存在 | pytest tripwire:upgrade head 表集==模型表集 |
| [BUG-002](BUG-002-scan-run-not-closed-on-failure.md) | 失败后 scan_runs 卡 running | 状态机只在成功路径收敛,异常出口漏收敛留孤儿 | pytest tripwire:扫描抛错后 run 收敛为 failed |
| [BUG-003](BUG-003-resume-skip-silent-coverage-gap.md) | 跳过/续跑的静默覆盖缺口 | 跳过/失败短路不留可区分标记、去重键不含逻辑版本 → 漏判/修复不传播 | pytest tripwire×2:复核失败写 needs_review;分级 resume 键含逻辑指纹 |
| [BUG-004](BUG-004-status-progress-contradiction.md) | 状态与派生进度视图矛盾(终态却全 ✓) | 进度只持久化 2 阶段、下游按状态猜;终态行仍被 mark_* 污染 | pytest tripwire:timed_out 时下游阶段不 ✓;swept 行 mark_* no-op |
| [BUG-005](BUG-005-get-interface-findingitem-missing-field.md) | 有 findings 的接口详情 500 | 响应模型 FindingItem 多处手写构造,新增必填 last_seen_scan_run_id 只改了 list_findings、漏了 get_interface | pytest tripwire:GET 有 findings 的接口返回 200 |
