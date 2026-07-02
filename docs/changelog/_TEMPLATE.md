# {标题}

- **编号:** {前缀}-{编号}
- **日期:** {YYYY-MM-DD}
- **状态:** 已完成 / 进行中 / 已废弃
- **类型:** 新功能 / Bug修复 / 运维操作 / 调研讨论 / 重构优化
- **关联 PR / Issue:** (可选)

<!--
使用说明(写完删掉本段):
1. 复制本文件为 docs/changelog/{前缀}-{编号}-{描述}.md
   前缀:FEAT- / FIX- / OPS- / DISC- / REFACTOR-;编号在同前缀下递增(查 README.md 索引)。
2. 按类型取舍小节,不适用的删掉即可(如纯讨论 DISC- 可只留《需求背景》《讨论过程》)。
3. 写完同步在 docs/changelog/README.md 对应分区追加一行索引。
4. 关联文档:
   - 新功能/改功能 → 同时更新 docs/features/{功能名}.md(母版 docs/features/_TEMPLATE.md)
   - Bug 修复 → 同时建/追加 docs/bugs/BUG-XXX(母版 docs/bugs/_TEMPLATE.md,含 tripwire)
-->

## 需求背景

{为什么要做这个,问题是什么}

## 讨论过程

{讨论了哪些方案,为什么选择当前方案;被否决方案的原因}

## 技术实现

{修改了哪些文件,核心逻辑是什么}

## 验证方式

{怎么验证改动是正确的;Python 项目至少包含 pytest 的具体命令或手动复现步骤}

```bash
cd backend && pytest app/tests/...
```
