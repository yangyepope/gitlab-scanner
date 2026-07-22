# 扫描引擎控制台化 —— 引擎目录端点 + IA(方案,暂不实现)

- **编号:** DISC-004
- **日期:** 2026-07-10
- **状态:** 已实现(见 [FEAT-028](FEAT-028-engine-catalog-endpoint.md);`GET /engines` 已上线)
- **类型:** 调研讨论
- **关联:** 多项目 [ADR-0019](../adr/0019-multi-project-isolation-boundary.md);引擎插件约定见 [CLAUDE.md](../../CLAUDE.md) 第三层「扫描引擎(插件)」;配置存储 [config_store.py](../../backend/app/services/config_store.py)

## 需求背景

用户希望把「扫描引擎」纳入控制台,并为**后面引擎扩展/添加**做好准备。核心约束需先讲清:

> **新增引擎"类型" = 代码 + 二进制,不是 UI 操作。** 引擎是 `ScanEngine` Protocol 的代码实现,在 `scan.py::_build_default_engines` 里注册,二进制由 `bin/install-tools.sh` 装。控制台只能**观测 / 开关 / 调参**已注册引擎,不能"从界面加引擎"。

因此正确形态是**数据驱动**:后端出一个引擎目录端点,前端照目录渲染;以后代码里加了新引擎,控制台自动出现,前端零改动。

## 讨论过程 / 决策

- **范围**:观测 + 配置,引擎保持**全局**(所有项目同一套引擎集)。
- **不做(本轮)**:每项目引擎开关。原因:引擎集在 `_build_default_engines` **构造期**固定,要按项目筛得改成运行时过滤,改动大、当前无明确诉求。**若将来要**,是 M3(每项目配置)的自然延伸,单独立项。
- **交付**:先出本方案文档,不改代码。前端据此排 UI;后端待确认后再建 `GET /engines`。

## 技术方案(待实现)

### 1. 新增只读端点 `GET /api/admin/engines`

从**真实注册的引擎实例**派生(不是硬编码列表),每项:

```jsonc
{
  "items": [
    {
      "name": "semgrep",              // 引擎标识(= scan_engine_runs.engine_name 前缀)
      "display": "Semgrep",
      "kind": "sast",                 // sast | cve | secrets | dataflow | ai
      "enabled": true,                // 由 *_OPTIONAL + 二进制是否存在推导
      "binary_present": true,         // 二进制健康(可执行文件在不在)
      "optional": true,               // *_OPTIONAL:缺二进制时降级 skipped 而非整体失败
      "config_keys": ["SEMGREP_RULES","SEMGREP_TIMEOUT_SECONDS","SEMGREP_OPTIONAL"]
    }
    // trivy / trufflehog / dependency_check / codeql / spotbugs / ai_sonnet / ai_opus …
  ]
}
```

- `enabled` / `binary_present`:引擎自己已知道是否降级(现有 `*_OPTIONAL` + 运行时探测),端点把这个状态显式暴露出来。
- `config_keys`:该引擎相关的 Settings 键(用前缀或显式映射),前端据此从 `/config` 拉出这些键分组展示。
- **AI 引擎**(`ai_sonnet`/`ai_opus`)一并列出;`ai_opus` 的存在与否由 `AI_ENGINE_DUAL_PASS` 决定。

### 2. 配置复用现有 `/config`(engines 组),按引擎归类

不新增配置接口。`config_store._CATEGORY` 里标 `engines` 的键按引擎前缀分组:

| 引擎 | 主要配置键 |
|---|---|
| Semgrep | `SEMGREP_RULES` / `_TIMEOUT_SECONDS` / `_OPTIONAL` |
| Trivy | `TRIVY_SCANNERS` / `_SEVERITY` / `_TIMEOUT_SECONDS` / `_OPTIONAL` |
| Trufflehog | `TRUFFLEHOG_TIMEOUT_SECONDS` / `_OPTIONAL` / `_VERIFY` / `_ONLY_VERIFIED` |
| DependencyCheck | `DEPENDENCY_CHECK_TIMEOUT_SECONDS` / `_OPTIONAL`(NVD key 在 access 组) |
| CodeQL | `CODEQL_OPTIONAL` / `_BUILD_TIMEOUT_SECONDS` / `_QUERY_TIMEOUT_SECONDS` / `_RAM_MB` / `_SUPPORTED_LANGUAGES` / 各语言 suite |
| SpotBugs | `SPOTBUGS_TIMEOUT_SECONDS` / `_OPTIONAL` / `_EFFORT` / `JAVA_BUILD_*` |
| AI | `AI_ENGINE_MODEL` / `_OPUS_MODEL` / `_DUAL_PASS` / `_VERIFY` / `_CONCURRENCY` …(注:verify/严重度/并发已可**每项目**覆盖,FEAT-027) |

改配置仍走 `PUT /config`,写后 `invalidate_scanner`(引擎构造期烘焙,需重建才生效——已有机制)。

### 3. 每引擎成本/运行:复用 `scan_engine_runs`

已有表 + `GET /cost-stats` / `GET /cost-runs`,按 `engine_name` 聚合即可("近 30 天运行 N 次 / 发现 M / token / 耗时")。

## 新增引擎的后端 checklist(文档化)

1. 写 `XxxEngine` 实现 `ScanEngine` Protocol:`scan()` 带 `*_TIMEOUT_SECONDS`;失败/超时/输出异常返回 `skipped`/`error` 不抛穿;输出收敛为 `FindingRow`;身份字段(`cwe_id`/`file_path`)在唯一写入口归一化(FIX-002)。
2. 注册进 `scan.py::_build_default_engines`(不散落判断)。
3. 加 `XXX_OPTIONAL` / `XXX_TIMEOUT_SECONDS` 等 Settings 字段 → 同步 `.env.example` → `config_store._CATEGORY` 里标 `engines`。
4. 二进制装进 `bin/install-tools.sh`,加 `*_OPTIONAL=true` 缺失时优雅降级。
5. 自动进 `GET /engines` 目录 + `/config` engines 组 → 控制台显示,**前端零改动**。

## 影响范围 / 验证方式

- 本轮**不改代码**,仅文档。实现时:新增 `GET /engines`(只读)+ 引擎目录派生逻辑 + 测试(断言目录含全部注册引擎、enabled/binary_present 正确、缺二进制引擎标降级)。
- 无 DB 变更。无新配置项。
