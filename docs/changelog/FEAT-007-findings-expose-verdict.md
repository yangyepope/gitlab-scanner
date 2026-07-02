# findings 接口暴露当前复核裁决(current_verdict)

- **编号:** FEAT-007
- **日期:** 2026-07-02
- **状态:** 已完成
- **类型:** 新功能
- **关联:** [DISC-003](DISC-003-optimization-assessment.md) P1、FEAT-004(复核 pass)、FEAT-005(review-stats)

## 需求背景

FEAT-004 复核 pass 对中/低置信 false_positive **保持 open 只降权**,依赖下游能看到裁决才能降权展示;但 `GET /admin/findings` 与 `/findings/{id}` 的响应**不含 post_process 裁决** → omniapi 控制台无法区分"未复核"与"AI 判中低置信 FP",降权无从落地。

## 技术实现

- `api/routes/admin.py`:
  - 新增 `VerdictInfo`(verdict / confidence / layer / reasoning)。
  - `FindingItem` 加 `current_verdict: VerdictInfo | None`(list 与 detail 共享,故两处都带)。
  - `_current_verdicts(session, ids)`:一次查询批量取 `FindingVerdictRow(is_current)`,避免 N+1。
  - `list_findings` 批量附裁决;`get_finding` 单条附裁决(404 判断移入 session 块内)。
- 无 DB / schema 变更(读既有 `finding_verdicts`)。

## 接口列表

| 方法 | 路径 | 变更 |
|------|------|------|
| GET | `/api/v1/admin/findings` | 每项新增 `current_verdict`(无裁决为 null) |
| GET | `/api/v1/admin/findings/{id}` | 同上 |

`current_verdict` 结构:`{verdict, confidence, layer, reasoning}`。控制台可据此对 `verdict=false_positive & confidence∈{medium,low}` 的 open finding 降权/打标。

## 验证方式

```bash
cd backend && pytest app/tests/api/test_admin.py   # 31 passed(含 current_verdict list+detail 断言)
pytest                                             # 912 passed
```

## 影响范围

- 只读接口增字段,向后兼容(新增可空字段)。
- `service interfaces` 详情里内联的 finding 列表暂不带 verdict(默认 null)——主 triage 列表/详情已覆盖降权场景。
