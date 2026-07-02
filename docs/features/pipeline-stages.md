# Pipeline 组件化(Stage / ScanContext / Pipeline)

> 归属:扫描编排层。路线图见 [roadmap-componentize-prompt-engines.md](../architecture/roadmap-componentize-prompt-engines.md) §A;A1 实现见 [FEAT-006](../changelog/FEAT-006-pipeline-primitives.md)。

## 需求背景

把 `RealScanner.__call__` 的硬编码流程逐步搬到声明式 pipeline:加/关步骤改配置而非改 `scan.py`。分四步走(A1 原语 → A2 引擎适配 → A3 pre-scan 适配 → A4 pipeline.yml),每步独立 PR、不破坏现有行为。

## 数据结构(backend/app/services/pipeline.py)

| 形状 | 说明 |
|------|------|
| `ScanContext` | 阶段间可变载体:`sc`(ServiceChange)/ `code_root` / `findings_so_far` / `metadata`(扩展点——新 stage 存自己命名空间,不改 dataclass);派生 `service_name`/`sha` |
| `Stage`(Protocol) | `name` + `async run(ctx)->StageResult` + `is_available(ctx)`(≙ 引擎 `*_OPTIONAL` 降级) |
| `StageResult` | `status: ok\|skipped\|error` + `message` + `fatal`(true 即停整条流水线) |
| `Pipeline` | 顺序 driver;list 步骤 = 并行组(gather);构造期校验重名/空名(`PipelineConfigError`) |

## 执行语义(与现状对齐,保证 A2/A3 是纯适配)

- 普通 `error` **隔离并继续**(今天各引擎即如此 soft-fail);`fatal=True`(如 source fetch 失败)停止后续。
- `is_available()=False` → 记 `skipped` 不执行;探针自身抛错也被隔离为 `error`。
- `asyncio.CancelledError` 永远传播(supersession 取消整个扫描)。

## 当前状态 / 后续

- **A1(本文档)已完成**:原语 + 10 单测;**尚未接线**,RealScanner 行为不变。
- A2:7 引擎包成 thin-adapter Stage;A3:pre-scan 4 步(dep/artifact/knowledge/llm-detect)包 Stage;A4:`pipeline.yml` loader + `when:` 条件。验收基准:同 manifest 跑出 finding 与 hardcode 路径完全一致。

## 影响范围

纯新增,无接线,无 DB 变更。

## 修改记录

- 2026-07-02(FEAT-006 / A1):新建原语模块与本文档。
- 2026-07-02(A2):新增 `services/stages.py:EngineStage` 适配器(ScanEngine→Stage,findings 累积到 ctx,状态映射;timeout/engine_error→非致命 error)。加性,RealScanner 未接线。
