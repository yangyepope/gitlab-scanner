# finding-corroboration(跨引擎互证)

> 后处理阶段:所有引擎 finding 落库后,把"≥2 引擎在同一位置报同一 CWE"聚成组,作为高置信信号。
> 关联:ADR-0016(互证机制)、[DISC-003](../changelog/DISC-003-optimization-assessment.md)(失效评估)、[FIX-002](../changelog/FIX-002-cwe-normalize-spotbugs-path.md)(身份字段修复)。

## 需求背景

单引擎(尤其 AI)有误报;两个独立引擎在**同一文件、±5 行、同一 CWE** 命中同一问题时,置信度显著提升。互证组供下游排序与复核 pass 参考。

## 数据结构 / 数据库设计

| 表 / 模型 | 字段 | 类型 | 说明 |
|-----------|------|------|------|
| `finding_groups` | `signature` | str | `<file>:<line_bucket>:<cwe>` 确定性签名 |
| `finding_groups` | `member_count` / `cross_type` / `confidence` | int / bool / str | 组规模;是否 AI+工具跨类;HIGH/MEDIUM/LOW(ADR-0016 §4) |
| `finding_groups` | `evidence` | JSON | `{engines, rule_ids}`(排序,便于 diff) |
| `findings` | `finding_group_id` | FK SET NULL | 每扫描重算时批量回填 |
| `findings` | `cwe_id` | str | **FIX-002 起在 `upsert_finding` 归一化为 `CWE-<int>`**(无补零);迁移 `backend/app/db/migrations/versions/b7e2c1a9d4f0_normalize_finding_cwe_ids.py` 修存量 |

## 配置项

无(`LINE_WINDOW=5` 为 ADR-0016 规格常量,非配置)。

## 接口列表

| 方法 | 路径 / 签名 | 参数 | 返回 | 鉴权 |
|------|------|------|------|------|
| 内部 | `corroborate(session, *, service_name)` | — | `CorroborationReport(findings_seen/groups_created/high/cross_type)` | — |

## 与其他模块 / 扫描引擎的交互

- 上游:`RealScanner.__call__` 在引擎全部落库后调用(每扫描一次,幂等:先删旧组再重算)。
- 下游:复核 pass(FEAT-004)与控制台读组置信度。
- **身份字段契约(FIX-002 沉淀)**:互证按 `(file_path, line, cwe_id)` 字符串比较,因此:
  - `cwe_id` 只能经 `upsert_finding`(内部 `normalize_cwe`)写入,统一 `CWE-<int>`,禁止引擎各写各格式(曾发生:CodeQL `CWE-022` vs Trivy/AI `CWE-22`,同 CWE 永不相等);
  - `file_path` 必须是**仓库相对路径**。SpotBugs 分析字节码、SARIF 给包路径(`com/x/A.java`),由引擎内 `_resolve_package_paths` 后处理为仓库相对(唯一后缀匹配;歧义/缺失保留原值不瞎猜)。
- 失败行为:互证在 scan 里软失败(SQLAlchemyError 只告警,finding 已持久化);缺 file/line/cwe 的 finding 成 LOW 孤证组,不报错。

## 影响范围

- `backend/app/services/findings/corroboration.py` — 互证本体(FIX-002 未改动它,改的是输入质量)
- `backend/app/services/findings/writer.py` — `normalize_cwe` + upsert 两路径应用
- `backend/app/services/engines/spotbugs.py` — `_resolve_package_paths`
- `backend/app/db/migrations/versions/b7e2c1a9d4f0_*.py` — 存量归一化
- 测试:`app/tests/services/findings/test_writer.py` / `test_corroboration.py` / `app/tests/services/engines/test_spotbugs.py`

## 验证方式

```bash
cd backend
pytest app/tests/services/findings/ app/tests/services/engines/test_spotbugs.py   # 83 passed
```

实际行为(2026-07-02,生产 PG):存量 8 行 `CWE-0xx` 已归一化(`select count(*) from findings where cwe_id ~ '^CWE-0'` → 0);重算 aam-parent 互证 `findings=625 cross_type=0` —— **该库各引擎确实无共址发现**(与复核判 26/27 误报互证),本修复为预防性 + 修 spotbugs 归因,非立竿见影提升 cross_type。

## 修改记录

| 日期 | 变更 | 关联 changelog |
|------|------|----------------|
| 2026-07-02 | 初版:CWE 归一化 + spotbugs 路径修复沉淀 | [FIX-002](../changelog/FIX-002-cwe-normalize-spotbugs-path.md) |
