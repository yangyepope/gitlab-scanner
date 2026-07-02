# AI 主引擎策略 — 把 AI 升为扫描主力，Semgrep / CodeQL 退到地基

## Status

Accepted (2026-06-15)

**§3.1 已被 ADR-0015 修订**:我在 §3.1 列的 5 个 hunt category（authz_bypass / business_logic / multi_step_attack / crypto_misuse / known_fp_drift）**缺乏 grounding**，已被 [ADR-0015](0015-final-scan-architecture.md) §9 废弃。新 category 集合 derive from `master_rules.json` + OWASP API Top 10。本 ADR 其余决定（AI 升为主引擎、Semgrep 退到地基、CodeQL 降级）仍然有效（CodeQL 在 ADR-0015 又回升到 P0，因为它是 AI per-interface scope 的图谱来源）。

**修订**:本 ADR 修订 [ADR-0012](0012-multi-engine-scan-architecture.md) 的第 6 条优先级（Semgrep / CodeQL 排在 AI 前面），并提升 AI 引擎的架构地位。其余 ADR-0012 内容仍有效。

## Context

ADR-0012 把扫描引擎层设计成多引擎并联，**优先级**:Semgrep #2 → CodeQL #3 → CVE #4 → AI #8。当时假设"Semgrep + CodeQL 召回够，AI 是补充"。

实测打脸:

- 真实 9 服务、504 接口、上千 Java 文件
- Semgrep `p/default`(已是 Semgrep registry 最广规则集)总共找 **14 个** finding（6 HIGH / 7 MEDIUM / 1 LOW）
- **5/9 个服务完全 0 finding** — 不是因为这些服务没漏洞，是因为它们的漏洞是**业务逻辑 / 鉴权 / 多步链**类，Semgrep 看不见
- 加 `p/java` + `p/owasp-top-ten` 还能加 30% 左右，**但模式引擎总和上限大概在 3 位数 findings**
- CodeQL 接进来能加 2-3 ×，**仍然是模式引擎**，**业务逻辑漏洞 1 个也找不到**

模式引擎找不到的"业务逻辑漏洞"才是 IAM 平台**最高危的漏洞类**:
- 鉴权绕过（缺 `@PreAuthorize` / 主体混淆 / IDOR）
- 多租户隔离漏（缺 `tenant_id` 检查）
- NHI 信任边界（Feign 内部接口被外网误暴露）
- 状态机违反（订单越权取消 / 业务不变量破坏）
- 多步攻击链（A 接口写 + B 接口读跨越鉴权）

**这些是这个平台真实的攻击面，模式引擎天生看不见**。继续优化 Semgrep 是错位投入。

## Decision

### 1. 战略转向:**AI 成为扫描主力引擎，Semgrep / CodeQL 退到"地基"位置**

**新的心智模型:**

```
AI + AgentSkills    主力 — 覆盖 业务逻辑 / 鉴权 / 多步链 / 项目反模式 / 加密语义误用
        +
Semgrep 地基        防回归 + OWASP 基础（SQL injection / XSS / 弱 TLS / 反序列化）
        +
CodeQL  地基(可选)  跨方法 taint 深度
        +
CVE 扫描 / Secrets / IaC 各自垂直 — 不和上面冲突
        ↓
AI 后处理层         跨引擎 verdict + 误报过滤 + 修复建议
```

**判断标准**:衡量"够不够"的标尺不再是"Semgrep 找了几个"，而是"业务逻辑类漏洞召回率"。

### 2. 修订 ADR-0012 §6 优先级

| ADR-0012 原优先级 | 新优先级 |
|---|---|
| 1. Findings schema | 1. Findings schema ✅（已完成 ADR-0013） |
| 2. Semgrep | 2. Semgrep（保留，仅作"地基"）✅ |
| 3. CodeQL | **2 (并列). AI + AgentSkills 主引擎** — 5 个 category 全部落实 |
| 4. CVE 扫描 | 3. AI 后处理（消费 AI + Semgrep 的 finding） |
| 5. 跨引擎融合 | 4. CVE 扫描 |
| 6. Secrets | 5. Secrets / IaC |
| 7. IaC | 6. 跨引擎融合 |
| 8. AI + AgentSkills | 7. CodeQL（**降级到可选** — 只在 AI 召回有遗漏的特定 taint 类问题再加） |

理由:
- **AI 主引擎是唯一能解决"业务逻辑漏洞召回"问题的方案** — 不做这个，无论加多少模式引擎都解决不了
- **CodeQL 降级到 7** — 它仍然有价值（深度 taint），但**投入产出比**比 AI 差:CodeQL 建库 + 写自定义查询 = 几天到几周；AI 加一个 category = 一天

### 3. AI 引擎完整设计

#### 3.1 五个 Hunt Category

每个 category 是独立的扫描任务（不同 prompt + 不同文件选择策略），可独立启用 / 禁用 / 调优。

| Category | 找什么 | 文件选择 |
|---|---|---|
| **authz_bypass** ✅ 已实现 | IDOR / 多租户绕过 / 缺 `@PreAuthorize` / 主体混淆 | 所有 controller 文件 |
| **business_logic** | 状态机违反 / 业务不变量破坏 / 幂等性问题 / 计算结果可控 | controller + 含"业务逻辑"关键词的 service 类 |
| **multi_step_attack** | 跨接口攻击链 / 上下文穿越 / 数据流跨边界 | 单服务**全部接口列表**（不按文件）— prompt 输入是接口清单 |
| **crypto_misuse** | JWT 签名密钥来源 / HMAC vs 加密混用 / KDF 参数错 / nonce 重用 — 语义层 | 含 `import javax.crypto` / `import java.security` / `import io.jsonwebtoken` 的文件 |
| **known_fp_drift** | CLAUDE.md "已知误报" 章节随代码演化失效:看 CLAUDE.md 描述的 FP 模式**当下是否还成立** | CLAUDE.md 第 5 节里点名的文件 |

每个 category 的 prompt 都遵循同一结构（system + user_template），见 `app/services/engines/ai/categories.py`。

#### 3.2 AgentSkills 选型规则

社区 754-skill 库（mukul975/Anthropic-Cybersecurity-Skills）跟我们用例**只有 ~130 个相关**（Web App / API Security / Vulnerability Management 等领域）。

**选型设计**:

```python
class SkillLoader(Protocol):
    """Selects relevant SKILL.md docs for a (category, file, CWE) triple."""
    async def select(
        self, *,
        category: HuntCategory,
        file_path: str | None,
        cwes: list[str],
        max_skills: int = 3,
    ) -> list[SkillRef]: ...
```

**选择算法（Phase 1，规则化）:**

1. 按 category 名匹配 skill domain 标签:
   - `authz_bypass` → Domain = "API Security" / "Web Application Security"
   - `crypto_misuse` → Domain = "Cryptography"
   - `business_logic` → Domain = "Web Application Security"
2. 按 CWE 标签精确匹配（每个 skill SKILL.md frontmatter 通常有 `cwes:` 字段）
3. 取前 N（默认 3）个 skill 拼到 AI prompt 的 "methodology" 段

**Phase 1 不做**:embedding 检索 / fuzzy 匹配 — 规则化已够用，向量检索留 Phase 2。

#### 3.3 LLM Adapter:支持本地 / 内部网关

如果数据合规要求源码不发外网，必须支持本地 LLM。`AIClient` Protocol 已经存在，加 OpenAI-compatible adapter（适配 Ollama / vLLM / 公司内部代理网关）。

```python
class OpenAICompatibleClient(AIClient):
    """Backed by any OpenAI-compatible /v1/chat/completions endpoint.
    Works for Ollama (default port 11434), vLLM, 公司内部代理，等等。"""
```

Settings 加一项 `LLM_PROVIDER: Literal["anthropic", "openai_compatible"]`，运行时选 adapter。**默认仍是 anthropic**;切换是部署配置而非代码改动。

### 4. AI 主引擎对其他组件的影响

#### 4.1 token / 成本预算

- 5 个 category × 平均 ~30 个 controller / 服务 = 150 LLM 调用 / 服务
- 单调用平均 8K input + 1K output token（Sonnet 4.6）≈ $0.03 / 调用
- 单服务完整扫描 ≈ **$4-5**
- 9 服务全量扫描 ≈ **$40-50**
- 增量扫描（按文件 hash 缓存 + 只跑变更 controller）≈ **几分钱 / webhook**

如果走本地 LLM，成本基本为 0（除了硬件）。

#### 4.2 缓存策略

- 跟知识入库一样，按**文件内容 hash + prompt version**缓存 AI 调用结果
- prompt 改了 → category 整体重跑
- 文件没改 + prompt 没变 → 跳过

#### 4.3 失败语义

跟 ADR-0012 §5 一致:engine 失败不阻塞流水线。AI 调用失败/超时/JSON 畸形 → 该 (category, file) finding = []，**不影响其他 category 或其他文件**。

### 5. Semgrep 的新定位

不是"主力" → 退到"地基":

- 跑得快 + 免费 → **每次扫描都跑，作为防回归基线**
- 找到的 finding 进同一张 `findings` 表，跟 AI 找的并列
- 跨引擎融合层判断:**两者都报 = 高 confidence;只 AI 报 = AI 后处理给更多关注**

不主动优化 Semgrep（A/B/C 各路径不做）— **优化投入压在 AI 主引擎上**:更多 category、更好 prompt、更好 skill 选型。

### 6. 成功标准

| 指标 | Phase 1 目标 |
|---|---|
| 业务逻辑漏洞召回（authz / 多租户） | ≥ 5 / 服务，平均 |
| AI 误报率（人工 review 后） | ≤ 30% |
| Semgrep 误报率 | ≤ 5%（保持） |
| 单服务全量扫描时间 | ≤ 5 分钟 |
| 单服务全量扫描成本 | ≤ $5 |
| 增量扫描时间 | ≤ 30 秒（命中缓存） |

## Consequences

### 好处

- **直接攻击核心问题**:业务逻辑漏洞召回，唯一可行的路径
- **架构简化**:不需要堆 5 个模式引擎来勉强凑覆盖
- **演进路径清晰**:加 category 比加引擎便宜得多
- **本地 LLM 兼容**:不被 Anthropic 锁定
- **Semgrep 仍然有用**:防回归 + OWASP 基础;不被废弃，只是位置调整

### 代价

- **依赖 AI 质量**:prompt 调优 / 模型选型 / hallucination 成为新风险面
- **成本不再是 $0**:每次扫描有 token 开销（虽然可控）
- **不是确定性的**:同输入可能产生不同输出 — 需要审计 trail 和 verdict 历史（ADR-0013 已设计）
- **CodeQL 投入推迟**:如果未来发现 AI 在 taint flow 上跟不上，再上 CodeQL，**到时是补救而不是前置**

### 不做的事

- **不**继续优化 Semgrep（不加规则包、不写自定义规则、不上 Semgrep Pro）
- **不**接入 CodeQL（推迟到"AI 不够"被证明那一天）
- **不**做向量 RAG 选 skill（规则化够用）
- **不**强行接 754-skill 库的全部（精选 ~130 个）
- **不**做云端 / 本地 LLM 混合策略（部署时选一个）

## Related

- [ADR-0011 业务知识入库 CLAUDE.md](0011-business-knowledge-via-claude-md.md)
- [ADR-0012 多引擎扫描架构（本 ADR 修订其 §6 优先级）](0012-multi-engine-scan-architecture.md)
- [ADR-0013 Findings Schema](0013-findings-schema.md)
