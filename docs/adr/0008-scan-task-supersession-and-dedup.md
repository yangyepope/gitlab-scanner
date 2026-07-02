# 扫描任务超越（Supersession）与去重策略

## Status

Accepted

## Context

扫描器接收 GitLab webhook 事件后触发扫描任务。在真实场景下：

- 开发者可能在短时间内连续 push 多次代码
- 同一个 commit 可能同时触发 `push` 和 `merge_request` 两个 webhook 事件
- 扫描器一次扫描需要数秒到数分钟

如果不加协调，会出现：

- 重复扫描同一份代码（浪费计算和 API 配额）
- 扫描慢于代码变更速度时，旧扫描跑完时代码已被新 commit 覆盖（结果无意义）
- 任务积压、并发资源耗尽

## Decision

引入「扫描协调器（ScanCoordinator）」，对到来的事件做两层调度。

**1. 去重 (Deduplication)**

- key = `(repo_url, after_sha)`
- 同一 commit SHA 触发的事件，**无论来自 push 还是 merge_request**，第二个直接标记为 `DEDUPED`，不进入扫描队列
- 理由：同 SHA = 同代码 = 同扫描结果，没有重做的意义

**2. 超越 (Supersession)**

- key = `(repo_url, ref)` 或 `(repo_url, mr_iid)`
- 同一分支（或同一 MR）的新事件到达时：
  - 旧扫描任务正在排队 / 执行 → 立即取消旧任务，启动新任务
  - 旧任务标记为 `CANCELLED`
- 不同分支 / 不同 MR → 并发执行，互不影响
- 理由：开发者连续 push 时，只想看到「最新代码的扫描结果」

**3. main 分支特殊处理**

- push 到 `main`/`master` 的扫描任务**不允许被取消**
- 即使短时间内 main 被合并多次，每次都跑完
- 实现：main push 事件的 `supersession_key = None`，绕过超越逻辑
- 理由：main 上每个 commit 都代表「已上线代码」，每次都需要独立完整的安全档案

## Consequences

- 同一份代码不会被扫两次（去重）
- 开发者快速连续 push 时，只扫最新代码（超越）
- main 分支每个 commit 都有独立扫描记录（兜底）
- **扫描实现必须支持 `asyncio.CancelledError` 优雅终止**
- **取消后的临时资源**（缓存目录、Semgrep/CodeQL 子进程）需要清理（实现细节）
- 状态机：`QUEUED → RUNNING → (COMPLETED | CANCELLED | FAILED | DEDUPED)`
- 协调器是 webhook 接入层和扫描执行层之间的中间件，下游扫描器不需要知道协调存在
