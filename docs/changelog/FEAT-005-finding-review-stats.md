# finding-review-stats 观测端点

- **编号:** FEAT-005
- **日期:** 2026-07-02
- **状态:** 已完成
- **类型:** 新功能
- **关联:** FEAT-004(AI 复核 pass)

## 需求背景

FEAT-004 上线后首扫 aam-parent 的 FP 率 26/27——需要长期观测复核效果(FP 率、自动关闭数、各引擎分布),才能校准 `AI_FINDING_REVIEW_AUTOCLOSE_CONFIDENCE` 及决定是否默认开启。现有 `verifier-stats` 只覆盖 scan 层 AI 自证,不含 post_process。

## 技术实现

- `api/routes/admin.py` 新增 `GET /api/v1/admin/finding-review-stats?service=<可选>`:join `finding_verdicts(layer=post_process, is_current)` × `findings`,聚合 verdict / confidence / engine,输出 `total_reviewed / false_positive / true_positive / needs_review / fp_by_confidence / auto_closed / fp_rate / by_engine`。风格对齐既有 `verifier-stats`。
- 无 DB 变更。

## 验证方式

```bash
cd backend && pytest app/tests/api/test_admin.py   # 30 passed(含本端点聚合断言)
```

## 影响范围

只读端点,不影响扫描链路。omniapi 控制台可直接接入做 FP 观测面板。
