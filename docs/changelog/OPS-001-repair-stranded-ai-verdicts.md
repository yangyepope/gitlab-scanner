# 修复被「两段式写入」搁浅的 AI finding 裁决/归属

- **编号:** OPS-001
- **日期:** 2026-07-07
- **状态:** 已完成
- **类型:** 运维操作
- **关联 PR / Issue:** [FIX-011](FIX-011-ai-checkpoint-verdict-stranding.md)、BUG-003

## 需求背景

FIX-011 前,凡在断点 checkpoint 之后、RealScanner 持久化之前挂掉的 AI 扫描(如 run 34 `timed_out`),其 finding 会永久停留在「无 scan 裁决 / 无 interface_id / 无 last_seen_scan_run_id」。续跑因 `ai_plan_runs.outcome='completed'` 跳过这些 plan,同 sha 重扫不会自愈。FIX-011 只堵住未来,存量需一次性修复。

发现快照:`aam-parent` / sha `182c0d86...` / `ai_sonnet`,45 条搁浅 finding(run 38 完成后由 84 收敛到 45,剩余即 run 34 已标 completed、被 run 38 跳过的那批)。

## 技术实现(操作步骤)

**前置:** 已部署 FIX-011 镜像(`docker compose build scanner && docker compose up -d scanner`)。重扫必须跑在修好的代码上,否则新 checkpoint 不会原子落裁决。

**精确定位(优于粗粒度全清):** 搁浅 finding 的 `interface_id` 为 NULL,无法直接按接口回连 `ai_plan_runs`,但其 `raw_output` 保留了 `interface_handler / category / prompt_version`,可经 `service_interfaces.handler` 映射到 `interface_id`,从而只删受影响的 plan(本次 35 条,而非全量 288 条,省 ~84% 重扫 token)。

1. 预览受影响 (service, sha, engine) 与将删 plan 数(先 SELECT 核对):
   ```sql
   SELECT count(*) FROM ai_plan_runs a
   WHERE a.service_name='aam-parent' AND a.engine_name='ai_sonnet'
     AND EXISTS (
       SELECT 1 FROM findings f
       LEFT JOIN finding_verdicts v ON v.finding_id=f.id AND v.layer='scan' AND v.is_current
       JOIN service_interfaces si ON si.service_name='aam-parent'
            AND si.handler = f.raw_output->>'interface_handler'
       WHERE f.engine='ai_sonnet' AND v.id IS NULL
         AND si.id = a.interface_id
         AND a.category_name  = f.raw_output->>'category'
         AND a.prompt_version = f.raw_output->>'prompt_version');
   ```
2. 删除这些 plan 记录(强制续跑重跑):把上面的 `SELECT count(*)` 换成 `DELETE`,`WHERE` 不变。本次结果 `DELETE 35`。
3. 触发同 sha 重扫(仅重跑被清的 plan,其余仍 completed 跳过):
   ```bash
   curl -s -X POST -H "X-Admin-Token: $SCANNER_ADMIN_TOKEN" -H "Content-Type: application/json" \
     -d '{"service":"aam-parent","sha":"182c0d86a03915836a438599be3d13087f2645eb"}' \
     http://localhost:8000/api/admin/scan
   ```
   新 checkpoint 代码在同一事务原子写 finding+scan裁决+interface归属+run_id;upsert 按 dedup_key 命中既有行,就地补齐三字段,不产生重复行。

> 稳健性:即便重扫再次超时,FIX-011 后每完成一个 plan 的裁决都已落库,续跑逐步收敛,不会再搁浅。

## 验证方式

```sql
-- 期望最终为 0(重扫完成后;运行中可能短暂 >0 为在飞部分)
SELECT count(*) FROM findings f
LEFT JOIN finding_verdicts v ON v.finding_id=f.id AND v.layer='scan' AND v.is_current
WHERE f.engine LIKE 'ai_%' AND v.id IS NULL;
```
```bash
# verifier-stats 的 no_verifier 应显著下降,total = confirmed+refuted+no_verifier 自洽
curl -s -H "X-Admin-Token: $SCANNER_ADMIN_TOKEN" http://localhost:8000/api/admin/verifier-stats
```

## 通用化(下次遇到同类搁浅)

把上面 SQL 里的 `aam-parent` / sha 换成命中的 (service, sha):先用 FIX-011 验证 SQL 找出所有 `engine LIKE 'ai_%' AND 无当前 scan 裁决` 的 finding,按其 `last_seen_sha` 分组确定 (service, sha),逐组执行删 plan + 重扫。
