# 选择性 verify(可配置)+ 修 claude_cli input token 遥测漏报

- **编号:** FEAT-023
- **日期:** 2026-07-08
- **状态:** 已完成
- **类型:** 新功能 / Bug修复
- **关联:** FEAT-009(成本指标)、本次会话 AI 提速 A/B

## 需求背景

两件事,同一批:
1. **AI 扫描慢**:实测 verify=on 21s/plan、off 7s/plan(~3x)。verify 是无差别对每条 finding 跑 refutation。用户要求可配置——默认开/关由运营者选,并支持只对高危做 verify 省时。
2. **成本遥测失真**:`claude_cli` 客户端只读 `usage.input_tokens`,而 CLI 把输入拆成 `input_tokens`(未缓存,常仅个位数)+ `cache_creation_input_tokens` + `cache_read_input_tokens`。结果 `scan_engine_runs` 里 input≈0、output 数十万,input 被低报约 1000 倍。

## 技术实现

- **选择性 verify**:新增 `AI_ENGINE_VERIFY_SEVERITIES`(默认 `"CRITICAL,HIGH,MEDIUM,LOW"` = 全部 = 行为不变),加入 `config_store` 白名单可经 `/admin/config` 运行时调。`AIEngine._scan_one` 的 verify 循环按此集合过滤:严重度不在集合的 finding **保留但跳过 refutation**(等价于对该条 verify-off,无 scan 裁决)。`AI_ENGINE_VERIFY`(全局开关)本就可运行时配置。
- **token 修正**:`ClaudeCliAIClient.complete` 的 input = `input_tokens + cache_creation_input_tokens + cache_read_input_tokens`(defensive None→0)。

## 配置项

| 键 | 默认 | 说明 |
|---|---|---|
| `AI_ENGINE_VERIFY` | false | 全局 verify 开关(已有,可运行时配) |
| `AI_ENGINE_VERIFY_SEVERITIES` | `CRITICAL,HIGH,MEDIUM,LOW` | verify 只作用于这些严重度;窄化到 `CRITICAL,HIGH` 可省 ~2-3x AI 时 |

`.env.example` 无需新增(默认即全量,行为不变);运营者按需经 `/admin/config` 调。

## 与其他模块的交互(含失败降级)

- 跳过 verify 的 finding 无 scan 裁决,与 verify-off 语义一致(落入 `no_verifier`,可区分)。
- 严重度集合空 → 视为不过滤(全 verify)。
- token 修正只影响遥测/成本展示,不改扫描逻辑。

## 影响范围 / 验证方式

- 改动:`core/config.py`、`config_store.py`、`engines/ai/engine.py`(verify 循环)、`engines/ai/client.py`(token 求和)。
- 测试:`test_ai_engine.py::test_selective_verify_by_severity`(CRITICAL 验、MEDIUM 跳)、`test_client_cli_usage.py::test_claude_cli_sums_cached_input_tokens`;全量 **1043 passed**。
- 端到端:`PUT /admin/config {AI_ENGINE_VERIFY_SEVERITIES:"CRITICAL,HIGH"}` → 下次扫描仅高危 verify;成本看板 input token 恢复真实量级。

## 修改记录

| 日期 | 变更 | 关联 |
|------|------|------|
| 2026-07-08 | 新建:可配置选择性 verify + 修 CLI input token 漏报 | FEAT-023 |
