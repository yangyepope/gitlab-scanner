# CodeQL --ram 旋钮 + P2 误诊修正

- **编号:** FIX-004
- **日期:** 2026-07-02
- **状态:** 已完成
- **类型:** Bug修复 / 调研修正
- **关联:** [DISC-003](DISC-003-optimization-assessment.md) P2

## 需求背景

DISC-003 P2 记录:实扫日志出现 `ai.codeql_provider — query failed rc=2 stderr=Not caching stages during query-loading, since max heap size is only 1800 MB`,当时判断为"CodeQL heap 太小导致查询失败",拟加 `CODEQL_RAM_MB` 传 `--ram` 修复。

## 讨论过程(活体验证推翻了原诊断)

在缓存的 aam-parent CodeQL DB 上直接实测,得到三个纠正:

1. **`--ram` 不直接设 JVM `-Xmx`**:`--ram=4096` 仍报 "max heap only 1800 MB";只有 `--ram≈8000` 才偶尔清除。`-J-Xmx4096m` 也无效。CodeQL 把 `--ram` 拆成堆+off-heap,堆只分到一部分。
2. **堆那行是非致命性能警告**:意为"堆不足以缓存查询编译阶段,故不缓存"(慢,不失败)。安全套件 `java-code-scanning.qls` analyze **本来就正常**(库里有 11 条 codeql finding 为证),default/auto 即可。
3. **rc=2 的真因是查询不兼容**,与内存无关:call-graph.ql 在 codeql 2.25.6 上报 `A fatal error occurred: ... Unknown kind "Table" [UNSUPPORTED_KIND]`。这是 `ai.codeql_provider` 的调用链查询——**且无害**:Java 调用链主力是 `MemoryCallGraphProvider`(FEAT-002),CodeQL 仅 fallback,查询失败即降级 Stub,不影响扫描。

结论:P2 原诊断("heap 导致失败")**错误**。`--ram` 修不了 rc=2;在 16GB 主机强制 `--ram=4096` 反而可能把足迹压小、变慢。

## 技术实现(保留可调旋钮,不强制值)

- `config.py`:新增 `CODEQL_RAM_MB: int = Field(default=0, ge=0)`——**default 0 = 不传 `--ram`,保持 auto**(无行为变化)。仅供 cgroup 受限、CodeQL 误判可用内存的主机显式调。
- `codeql_database.py`:`codeql_ram_args()` 单点生成 `--ram` 参数;`database create` + engine `database analyze` + ai provider `database analyze` 三处 splat 引用。
- `.env.example`:如实注释(soft budget;不设 -Xmx;堆警告非致命)。
- **不在 docker-compose 里强制任何值**(auto 在本 16GB 主机已最优)。

## 遗留(记入 DISC-003,单独处理)

- call-graph.ql 与 codeql 2.25.6 不兼容(`UNSUPPORTED_KIND: Table`)→ AI-scope CodeQL fallback 实际失效。**当前无害**(memory provider 主力)。后续要么修查询元数据以适配新版、要么退役该 CodeQL 调用链 provider(memory 已覆盖 Java/Kotlin)。

## 验证方式

```bash
cd backend
pytest app/tests/services/engines/test_codeql_engine.py app/tests/services/engines/test_codeql_provider.py   # 29 passed(含 codeql_ram_args 两分支)
pytest   # 914 passed
```

实际行为(容器 + 缓存 DB):安全套件 analyze 正常产出、无致命错;`--ram` 对堆警告的影响如上实测记录;`settings.CODEQL_RAM_MB` 默认 0(auto)。

## 影响范围

- 默认 0 → 三处 codeql 调用行为不变(不加 `--ram`)。
- 仅为运维提供一个标准 CodeQL 内存调优旋钮;非"修复"(原以为的失败是误诊)。
- 无 DB / 接口变更。
