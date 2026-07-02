# codebase-memory 图缓存治理 —— HOME 注入迁移 + 启动清空 + LRU 上限

- **编号:** FEAT-003
- **日期:** 2026-07-01
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** FEAT-002 / DISC-001

## 需求背景

FEAT-002 引入 `MemoryCallGraphProvider` 后遗留一个增长问题:`codebase-memory-mcp` 把每个 project 的图存成一个 `.db` 文件。落点有两个隐患:

1. **位置错**:数据目录固定在 `$HOME/.cache/codebase-memory-mcp/`,容器里即 `/home/scanner/.cache/...` —— 在**容器可写层**,不在 `scanner-cache` 持久卷上,也不受 `DISK_FREE_MIN_PCT` 水位守卫管辖。
2. **只增不减**:`RealScanner` 是**全进程单例**(`main.py` 1-slot memoize),provider 的 `_project_cache` 随扫过的每个 `(repo, sha)` 累积,**长期不重启的容器**里图会无限堆积(实测单个 Java 服务图可达 137MB)。

## 讨论过程

- **数据目录怎么控制?** 实测 `config list` 只有 `auto_index` 两项,**无专用 cache/data-dir 配置**;`XDG_CACHE_HOME` 不生效;唯一开关是 `HOME`(`HOME=/tmp/x` → 数据落 `/tmp/x/.cache/...`)。
- **要不要持久化到卷?** 否决。图是**纯派生的临时 scope 数据**,project 名按 sha-dir 派生,每次扫描都是新 sha → 新 project,跨重启无复用价值。所以目标不是"持久",而是"**放到受管卷 + 主动清理**"。
- **清理策略选型**:
  - 方案 A(采用):**迁移到受管卷 + 启动清空 + 运行时 LRU 上限**。启动清空治跨重启残留;LRU 治长命容器内增长(这是核心诉求)。
  - 方案 B(否决):只迁移 + 启动清空。对**永不重启**的容器无效——运行期仍无限增长。
  - 方案 C(否决):只靠 `DISK_FREE_MIN_PCT` 水位守卫(与 source 缓存同约定),无主动淘汰。图撑满盘后 index 才失败降级,属被动、滞后。
- **HOME 会不会污染别的?** 会——scanner 进程的真实 `HOME` 还挂着 `.m2`、`claude` CLI 配置。故**不改全局 HOME**,而是只给 memory 子进程注入 `env={**os.environ, "HOME": <cache_dir>}`(`default_runner` 支持 `env=`,与 `codeql_database` / `dependency_check` 传 `env` 同写法)。

## 技术实现

### 改动文件

- `backend/app/core/config.py`:新增
  - `MEMORY_GRAPH_CACHE_DIR: str = "/var/cache/gitlab-scanner/memory-graph"`(`CACHE_DIR` 下,与 `CODEQL_DB_CACHE_DIR` 同卷同级)
  - `MEMORY_GRAPH_CACHE_MAX_PROJECTS: int = Field(default=16, ge=1)`
- `.env.example`:同步上述两项(注释式可选覆盖,与其余 `MEMORY_GRAPH_*` 同风格)。
- `backend/app/services/engines/ai/memory_call_graph_provider.py`:
  - 构造器加 `cache_dir` / `max_projects`;`self._home_env = {**os.environ, "HOME": str(cache_dir)}`,传给**所有** memory 子进程(index / query / delete)。
  - `_prepare_cache_dir()`:首次 index 前**一次性** mkdir + 清空 `<cache_dir>/.cache/codebase-memory-mcp`。仅在**真实 runner 路径**(`runner is None`)执行——注入 runner 的测试永不碰真实盘;best-effort,失败只告警不中断扫描。
  - `_evict_if_over_cap(current_key)`:建成新图后,若存活图数 > `max_projects`,按插入序(LRU)对最老图调 `delete_project` 并从缓存移除;当前图永不被淘汰;仅统计/删除成功建成(非 None)的图。
  - `_delete_project()`:走同一 runner + `env`;错误经 `_run_json` 收敛为告警,不抛穿。
- `docker-compose.yml`:`scanner` service 显式加 `MEMORY_GRAPH_CACHE_DIR` 环境变量(与 `CACHE_DIR` / `CODEQL_DB_CACHE_DIR` 并列,保持配置可见)。

### 接口/数据结构变更

- 无 DB schema 变更,无 Alembic 迁移。`ReachableMethod` / `InterfaceScope` 契约不变。

## 验证方式

```bash
cd backend
pytest app/tests/services/engines/test_memory_call_graph_provider.py   # 21 passed(18 原有 + 3 新)
pytest                                                                  # 873 passed(全量回归)
```

新增单测:`test_injects_home_into_memory_subprocess`(断言 index+query 子进程 env 都带 `HOME=<cache_dir>`)、`test_lru_evicts_oldest_project_over_cap`(cap=2 扫 3 个 code_root → 对最老 `proj-a` 调 `delete_project`,其缓存条目被移除故重扫会重建)、`test_no_eviction_under_cap`。

真实行为验证(真 binary,非 stub):`runner=None` + tmp `cache_dir` + `max_projects=1`,依次索引两个极小 Java 服务:

- 图 `.db` 落在 `<cache_dir>/.cache/codebase-memory-mcp/`(**不在 home**)✓
- 索引第二个服务(超 cap=1)后,第一个服务的图**被 `delete_project` 删除**(目录里只剩第二个)✓
- scanner 真实 `~/.cache/codebase-memory-mcp/` **无泄漏**(HOME 注入正确限定在子进程)✓
- 调用链结果仍正确(handler + callee 跨类解析)✓

## 影响范围

- 仅影响 memory 图 `.db` 的**落点与生命周期**;调用链结果、降级链、其它引擎均不变。
- 生产上图数据从容器层迁到 `scanner-cache` 卷;长命容器内图数被 `MEMORY_GRAPH_CACHE_MAX_PROJECTS` 兜住。
- 被淘汰图若同一 `(repo, sha)` 再次扫描会触发一次重新 index(`mode=fast`),代价可接受。
- 详见 [docs/features/ai-call-graph-providers.md](../features/ai-call-graph-providers.md) 的"缓存治理"小节。
