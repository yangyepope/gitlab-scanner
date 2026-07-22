# finding-runs 批次口径对齐扫描历史(含零产出与失败产出)

- **编号:** REFACTOR-002
- **日期:** 2026-07-08
- **状态:** 已完成
- **类型:** 重构优化
- **关联:** FEAT-013(finding-runs / recent_runs)、FEAT-019(逐引擎去重)

## 需求背景

服务详情页 Findings 标签「按扫描批次」pill 走 `finding-runs` 端点(FEAT-013),原实现 INNER JOIN
`finding_scan_runs` 观测表 + `limit=3`,只列「最近 3 次**真正产出过** finding 的扫描」。用户发现三处对不上:

- 引擎 chip `ai_sonnet 116 开放`(全部 open 去重总数)vs 批次 pill `#40 1 / #39 22 / #38 57`,加起来 80 ≠ 116;
- 批次编号 #40/#39/#38 与「扫描历史」的 #41/#40/#39 不一致。

根因(DB 实测 aam-parent · ai_sonnet):open 漏洞按批次 = #40:1 / #39:22 / #38:57 / **#30:36** = 116。
其中 **#30 是 `failed` 却有 36 产出**(失败前已写库并观测),**#41 是 `completed` 但 ai_sonnet 零产出**。
原口径:漏掉更早的 #30(limit=3 挡住)、漏掉零产出的 #41(INNER JOIN 无观测行) → 三处对不上、编号割裂。

## 讨论过程

- **批次集合选哪批?** 用户在「仅对齐扫描历史」「仅列有产出」「全部对齐+含0」间选**「全部对齐+含0」**:
  列「有匹配产出的 run(含 failed #30)∪ 已完成的 run(含零产出 #41)」,零产出显示 0。既让和=总数,
  又与扫描历史编号一致,还排除掉一堆 aborted/失败零产出噪声。
- **为何不列所有 completed 历史?** 会堆一排零产出 pill;靠 `limit=20 + started_at desc + 「非累计」说明`
  兜底,绝大多数情况 pill 和 = chip 总数。
- **筛选为何下沉到 JOIN ON?** LEFT JOIN 后把 rule_prefix/severity/status/engine 放 WHERE 会退化成 INNER,
  又把零产出/失败 run 过滤掉;必须放 ON。

## 技术实现

- `app/api/routes/admin.py` `list_finding_runs`:
  - `select_from(ScanRunRow)` + 两级 `outerjoin`(finding_scan_runs、findings),筛选条件收进 `and_(*finding_on)` 下沉到 findings 的 ON。
  - 计数改 `func.count(func.distinct(FindingRow.id))`——LEFT JOIN 未匹配为 NULL,不计入 → 零产出为 0。
  - `where(or_(FindingRow.id.isnot(None), ScanRunRow.status == "completed"))` 保留「有产出 ∪ 已完成」。
  - 补 `from sqlalchemy import and_, or_`。docstring 更新口径。
- 前端 security-platform:`hooks.ts useServiceFindingRuns` limit 3→20;`services/$name.tsx` 批次 pill
  零产出计数置灰 + 加「数字为该次扫描去重产出,非累计;开放总数见上方引擎筛选」说明小字。透传/类型不变。

## 验证方式

```bash
cd backend && pytest app/tests/api/test_admin.py -q   # 49 passed
# 新增 test_finding_runs_includes_completed_zero_and_failed_with_output:
#   completed 零产出=0、failed 有产出保留、failed/aborted 零产出排除、started_at 降序
```

线上(aam-parent · ai_sonnet)重建镜像后:
`GET /api/admin/services/aam-parent/finding-runs?engine=ai_sonnet&status=open&limit=20`
→ 5 批次 `#41:0(completed) / #40:1 / #39:22 / #38:57 / #30:36(failed)`,和=116,编号含 #41 与扫描历史对齐。
