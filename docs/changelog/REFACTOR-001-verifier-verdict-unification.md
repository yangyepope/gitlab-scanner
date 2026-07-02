# verifier 结果统一到 finding_verdicts(消除双轨存储)

- **编号:** REFACTOR-001
- **日期:** 2026-07-02
- **状态:** 已完成
- **类型:** 重构优化
- **关联:** [DISC-003](DISC-003-optimization-assessment.md) P2、ADR-0013、FEAT-004/005/007

## 需求背景

scan 层 verifier 的判定存在 `findings.raw_output['verifier']`(JSON blob),post_process 复核存在 `finding_verdicts` 表——同类"AI 对 finding 的裁决"两套存储。`verifier-stats` 只能解析 JSON,与 `finding-review-stats`(查表)不一致。违反 CLAUDE.md"单一数据源、禁双轨"。

## 技术实现(单一数据源 = finding_verdicts)

- `findings/writer.py`:新增 `ScanVerdictInput`(transient DTO)+ `FindingInput.scan_verdict`(**不落库**,仅作传输)。
- `engines/ai/engine.py:_verify`:survivor 不再写 `raw_output['verifier']`,改设 `f.scan_verdict`。
- `services/scan.py`:RealScanner upsert 循环里,`f.scan_verdict` 存在则 `add_verdict(layer="scan")`——单一权威写入点(有 finding_id,所有引擎统一)。
- `api/routes/admin.py:verifier-stats`:改为查 `finding_verdicts(layer="scan", is_current)` join ai_% findings,不再读 `raw_output` JSON。响应结构不变。
- **迁移** `backend/app/db/migrations/versions/c3f8a1e6b2d9_backfill_scan_verdicts.py`:把存量 `raw_output['verifier']` 回填为 scan 裁决行。**加性、幂等、非破坏**:仅对无任何裁决的 finding INSERT(护 at-most-one is_current 不变量);不动 raw_output;downgrade 删 layer='scan' 行。

## 数据结构 / 数据库设计

- 无 schema 变更(复用 `finding_verdicts`,`layer='scan'` 早已在枚举内)。
- 迁移仅 INSERT 数据行。

## 与其他模块交互

- AI 引擎不写 AI finding 的 post_process 裁决(FEAT-004 复核只覆盖 SAST 工具引擎),故 AI finding 只有 scan 裁决 → `is_current` 恒真,`verifier-stats` 按 `layer='scan' AND is_current` 准确。
- `FindingDetail.verifier`(get_finding 从 raw_output 提取)对旧行仍兼容;新行该字段为 null,裁决经 `current_verdict`(FEAT-007)暴露。

## 验证方式

```bash
cd backend
pytest app/tests/services/test_scan.py         # 含 scan_verdict → finding_verdicts(layer=scan) + raw_output 无 verifier
pytest app/tests/api/test_admin.py             # 含 verifier-stats 查表
pytest                                          # 916 passed
```

实际行为:重建镜像后 entrypoint bootstrap 跑 `upgrade head` 应用回填迁移(`alembic_version=c3f8a1e6b2d9`);verifier-stats 从表出数。

## 影响范围

- 核心 AI 扫描路径:verifier 判定的存储位置变更(行为不变——refuted-high/med 仍丢弃,survivor 仍保留)。
- 新写单轨(只进表);旧 `raw_output['verifier']` 存量经迁移回填,不销毁(作历史归档,已无查询依赖)。
- 无接口结构变更(verifier-stats 响应字段不变)。
