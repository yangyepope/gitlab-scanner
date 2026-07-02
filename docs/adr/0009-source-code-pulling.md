# 拉源码模块（SourceProvider）的设计决策汇总

## Status

Accepted

## Context

扫描器需要把目标服务的源码拉到本地才能跑 Semgrep / CodeQL。拉源码看似简单，
实际涉及 12 个互相耦合的设计点（路径布局 / 安全 / 缓存 / 并发去重 / 并发上限 /
拉取方式 / 时机 / 失败重试 / 取消清理 / 认证 / 资源限制 / 可观测）。任何一项选错
都会在生产被打脸。

工具是通用型——支持多 repo / monorepo / 混合三种代码布局（见 ADR-0001）。所以
拉源码模块的设计**不能针对某一种布局优化**。

## Decision

合并写在一份 ADR 里，因为这 12 个决策互相关联，单独看每条都很弱：

### 1. 缓存粒度 = 整个 repo，以 `(repo_url, sha)` 为 key

不按 service.path_in_repo 拉子目录的原因：
- monorepo 一次 push 触发 N 个 ServiceChange，按子目录拉等于重复拉同一份内容 N 次
- 跨服务追踪（Phase 2+）需要其他服务的代码，子目录粒度拉不到
- SHA 是 commit 的内容指纹，缓存命中等价于"代码 100% 一致"，正确性最强

### 2. 拉取方式 = GitLab API archive.tar.gz endpoint

`GET /api/v4/projects/:id/repository/archive.tar.gz?sha=<sha>`

不用 `git clone` 的原因：
- 不需要在容器里装 git 二进制
- 认证统一走 `PRIVATE-TOKEN` header，不会把 token 写进 URL（避免日志泄露）
- 一次 HTTP 调用，stream 流式下载，实现简单

权衡：
- 缺点：每次都是全量下载，不能像 git 那样做增量。同 SHA 缓存命中后没问题
- Phase 3+ 如果要做"同分支不同 commit 间的增量更新"，可以再加 git clone 后端

### 3. 拉取时机 = 独立模块，scanner 通过依赖注入调用

不放在 scanner 内部的原因：
- 独立的 SourceProvider 可单元测试、可换实现（mock / 真 GitLab / 本地 fixture）
- 全局并发上限、缓存共享必须放在共享单例里
- scanner 拿到 `await source.fetch_service(sc)` 就够了，不关心怎么拉

### 4. 路径布局

```
<CACHE_DIR>/
└── repos/
    └── <sha1(repo_url)>/      ← URL 哈希，避特殊字符/注入
        └── <full_sha>/        ← 40 位 commit SHA
            ├── .ready         ← sentinel，仅完整拉完后才创建
            └── src/           ← 源码本体（GitLab 顶层目录已 flatten）
```

CACHE_DIR 默认 `/var/cache/gitlab-scanner`，可通过环境变量覆盖。
Docker / K8s 场景下要挂 volume / PVC 持久化（不然容器重启缓存全丢）。

### 5. 路径安全

- `path_in_repo` 启动时拒绝绝对路径、`..`
- tar 解压时遍历所有 member：拒绝 `..`、绝对路径、symlink/hardlink
- 用 `Path.relative_to()` 做最终校验，防止任何形式的逃逸

### 6. 并发去重（per-sha 锁）

`asyncio.Lock` per `(repo_url, sha)`。同 SHA 多个并发 fetch 请求中，第一个负责
真正拉取，其他等结果。避免重复下载同一份内容。

### 7. 全局并发上限

`asyncio.Semaphore(MAX_CONCURRENT_PULLS)`（默认 5）。控制同时活跃的 GitLab
archive 下载数，防止：
- GitLab API 限流（429）
- 带宽吃满
- 磁盘 I/O 排队

### 8. 失败处理

- 401/403 → `AuthenticationError`，**不重试**（token 错就是错）
- 404 → `NotFoundError`，**不重试**（仓库/sha 不存在）
- 429 → `RateLimitedError`，**重试**（tenacity 指数退避，最多 4 次）
- 5xx / 网络错误 / 超时 → 重试
- 磁盘满 → `DiskFullError`，立即报错（不重试）

### 9. 取消语义

使用 `.tmp` 后缀 + 原子 rename + finally 清理：

```
1. 下载到 <sha>.tar.gz.tmp
2. 解压到 <sha>.tmp/
3. 原子 rename 到 <sha>/
4. 创建 .ready sentinel
```

任何中断（CancelledError 或 Exception）→ 清理所有 .tmp 残留 + 已部分写入的
target dir。读者永远只能看到"完整或不存在"的缓存。

### 10. 认证

`PRIVATE-TOKEN` HTTP header，从 `Settings.GITLAB_ACCESS_TOKEN` 读取（推荐
Group Access Token，scope: `read_api` + `read_repository`）。

token **绝不**：
- 出现在日志（任何级别）
- 写入文件系统
- 出现在 URL 中

### 11. 资源限制

- `MAX_REPO_SIZE_MB`（默认 5000）：streaming 下载时实时计字节，超 → 立即中断
- `PULL_TIMEOUT_SECONDS`（默认 300）：单次拉的 HTTP 超时
- `DISK_FREE_MIN_PCT`（默认 10）：拉取前检查磁盘剩余空间，不够 → 拒绝
- `CACHE_SOFT_LIMIT_GB` / `CACHE_HARD_LIMIT_GB`：缓存空间软/硬上限（LRU 清理留待 Phase 2.5）

### 12. 可观测

- 结构化日志：`downloading archive: project_id=X sha=Y` / `fetched repo=...`
- 取消、失败、命中缓存都有对应日志
- 预留 metric 钩子：拉取时长 / 命中率 / 失败计数（Phase 2.5 接 Prometheus）

## Consequences

### 好处

- 同 SHA 多 ServiceChange 共享一份缓存
- 容器不需要 git 二进制
- 取消时不留垃圾文件
- token 不可能被日志、URL、文件系统泄露
- 大型 repo（GB 级）会被资源限制保护
- 路径相关攻击有多层防御

### 代价

- 头一次拉大 repo 慢（archive endpoint 没有增量）→ 可以接受，长尾命中缓存
- 容器场景必须挂 volume → 部署文档要明确
- 多实例部署若要共享缓存，需要 NFS / 对象存储后端（当前实现是本地磁盘）

### 暂未实现（留给 Phase 2.5）

- 缓存软/硬上限的实际 LRU 淘汰逻辑（当前只检查启动残留）
- 多实例共享缓存的 backend（本地磁盘 → S3/MinIO）
- 缓存命中率、拉取时长等 Prometheus metrics 接出
- git clone 后端（增量更新场景）
