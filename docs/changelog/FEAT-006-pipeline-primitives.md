# Pipeline 原语(Stage / ScanContext / Pipeline)— 路线图 A1

- **编号:** FEAT-006
- **日期:** 2026-07-02
- **状态:** 已完成
- **类型:** 新功能(纯新增,不改现有行为)
- **关联:** docs/architecture/roadmap-componentize-prompt-engines.md §A

## 需求背景

路线图 A 段(组件化)的基石:`RealScanner.__call__` 目前把 fetch → extract → pre-scan 4 步 → 7 引擎 → 互证 → 复核硬编码在一个长函数里,加/关一个步骤都要改 `scan.py`。A1 先落三个原语,A2/A3(引擎、pre-scan 包成 Stage)与 A4(pipeline.yml loader)在其上小步推进。

## 技术实现

新增 `backend/app/services/pipeline.py`(**无任何现有代码接线**,RealScanner 行为不变):

- `ScanContext` dataclass:阶段间传递的可变对象(`sc` / `code_root` / `findings_so_far` / `metadata` 扩展点;派生 `service_name` / `sha`)。
- `Stage` Protocol:`name` + `async run(ctx) -> StageResult` + `is_available(ctx)`(对应引擎现有 `*_OPTIONAL` 降级语义)。
- `StageResult`:`status ∈ ok|skipped|error` + `fatal`(source fetch 这类失败即停;普通 error 隔离后继续,与今天引擎 soft-fail 一致)。
- `Pipeline`:顺序 driver,list 步骤为并行组(`asyncio.gather`);**构造期校验**(重名/空名 → `PipelineConfigError`,对应 A.4 "配置错误启动期报错");`CancelledError` 永不吞(supersession);`is_available` 抛错也被隔离。

## 验证方式

```bash
cd backend
pytest app/tests/services/test_pipeline.py   # 10 passed
pytest                                       # 901 passed(回归,行为零变化)
```

用例:顺序保序 / 并行组真并发(墙钟断言)/ 不可用跳过且不执行 / 错误隔离继续 / fatal 即停 / 取消传播 / 探针抛错隔离 / 重名与空名构造期拒绝 / ScanContext 派生字段。

## 影响范围

纯新增模块,现有扫描链路无变化。后续 A2(7 引擎包 Stage)、A3(pre-scan 包 Stage)、A4(pipeline.yml)在此之上,每个独立 PR。
