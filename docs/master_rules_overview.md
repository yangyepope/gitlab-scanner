# `master_rules.json` 设计与内容说明

> 给领导汇报使用，描述本规则集的作用、来源、结构与覆盖范围。

---

## 一、这是什么文件

`master_rules.json` 是 **AI 驱动安全测试平台的最终统一安全规则库**，由 **5 个业界主流安全工具** 的规则数据合并、去重、规范化后整合而成的单一权威规则集。

- 文件位置：`data/master_rules.json`
- 文件体积：5.5 MB
- 总规则数：**2,038 条主体规则** + **333 张 CWE 概念卡片**
- 主要用途：作为 AI Agent 代码审计、安全扫描、漏洞分析时的权威规则参考依据

---

## 二、为什么需要这个文件

### 2.1 解决的问题

原有项目内部维护的 397 条规则存在以下问题：

1. **无权威依据**：规则全部由 AI 直接生成，无来源、无 CWE 标注、无 OWASP 映射
2. **可信度无法核查**：开发同学问"这条规则的依据是什么"时无法回答
3. **覆盖盲点未知**：不知道哪些类型的漏洞还没建规则
4. **语言局限**：主要覆盖 Java，对其他语言支持薄弱

### 2.2 建设思路

放弃 AI 自创规则，**改用业界已建立的权威安全规则库作为基础**：

| 工具 | 角色 | 选用理由 |
|------|------|---------|
| **Semgrep** | 主体规则源 | 业界使用最广的开源 SAST，1,689 条安全规则，100% 带 CWE，87% 带 OWASP |
| **CodeQL** | 主体规则源 | GitHub 官方维护的 SAST 引擎，821 条安全查询，含独有的 `precision` 评分 |
| **ZAP** | 辅助验证 | OWASP 旗下开源 DAST，权威漏洞分类参考 |
| **Burp Suite** | 辅助验证 | PortSwigger 商业标杆，183 个漏洞类型完整描述 |
| **AWVS（Acunetix）** | 辅助验证 + 真实案例 | 8,681 条经筛选的高价值条目，含真实 CVE 实战案例 |

---

## 三、文件结构

整个文件是一个 JSON object，包含 **3 大顶层部分**：

```
master_rules.json
├── metadata           // 元数据：生成时间、统计、合并策略
├── concept_cards      // 333 张「漏洞概念卡片」，按 CWE 编号索引
└── rules              // 2,038 条具体「规则」，按规则 ID 索引
```

### 3.1 metadata —— 元数据

记录文件生成信息与统计摘要，方便快速了解全貌。

```json
{
  "generated_at": "2026-06-04T...",
  "total_rules": 2038,
  "total_concept_cards": 333,
  "primary_sources": ["Semgrep", "CodeQL"],
  "supplementary_sources": ["ZAP", "Burp", "AWVS (T1)"],
  "merge_strategy": {
    "key": "(primary_cwe, primary_language, jaccard(name_tokens)>=0.6)",
    "strictness": "strict"
  },
  "stats": { "rules_by_language": {...}, "top_cwes": {...} }
}
```

### 3.2 concept_cards —— 漏洞概念卡片

按 **CWE 编号** 索引的"漏洞知识卡片"，共 **333 张**。每张卡片描述一个漏洞类型（如 SQL 注入 = CWE-89），并把 DAST 工具（ZAP / Burp）和 AWVS 真实案例作为该 CWE 的"辅助证据"挂载进来。

**示例（CWE-89 SQL 注入）：**

```json
{
  "cwe": "CWE-89",
  "name": "Improper Neutralization of Special Elements used in an SQL Command",
  "owasp_top10_2021": "A03",
  "supplementary": {
    "zap":              [ ... 8 条 ZAP DAST 规则 ... ],
    "burp":             [ ... 5 条 Burp issue 类型 ... ],
    "awvs_high_value":  [ ... 923 条 AWVS 实战案例 ... ]
  }
}
```

**作用**：当一条规则触发后，可立即从概念卡片中拿到该 CWE 的：
- 标准描述与命名
- OWASP Top 10 分类
- 各 DAST 工具的对应规则 ID（用于跨工具验证）
- 该漏洞在真实产品中曾经出现的 CVE 案例

### 3.3 rules —— 具体规则

按 ID 顺序排列的 **2,038 条** 具体规则。每条规则代表一个**特定语言 × 特定代码模式**的安全检测点。

**示例（Spring CSRF 保护被禁用）：**

```json
{
  "id": "RULE-1180",
  "name": "Disabled Spring CSRF protection",
  "primary_cwe": "CWE-352",          // ← 反查 concept_cards["CWE-352"]
  "all_cwes": ["CWE-352"],
  "owasp_top10_2021": "A01",
  "languages": ["java"],
  "primary_language": "java",
  "technology": ["spring"],
  "severity": "WARNING",
  "descriptions": [
    {"tool": "Semgrep", "text": "..."},
    {"tool": "CodeQL",  "text": "..."}
  ],
  "primary_sources": [
    {"tool": "Semgrep", "id": "spring-csrf-disabled"},
    {"tool": "CodeQL",  "id": "java/spring-disabled-csrf-protection"}
  ]
}
```

**每条规则记录**：规则名、关联的 CWE、OWASP 分类、适用语言、框架/技术栈、严重等级、来自不同工具的描述、原始规则 ID。

---

## 四、内容覆盖维度

### 4.1 编程语言（28 种）

| 语言 | 规则数 | 语言 | 规则数 |
|------|-------|------|-------|
| Python | 292 | PHP | 59 |
| JavaScript | 276 | YAML | 46 |
| **Java** | **270** | Solidity | 33 |
| HCL (Terraform) | 196 | Swift | 32 |
| C++ | 155 | Rust | 26 |
| Ruby | 135 | TypeScript | 21 |
| Go | 122 | Kotlin | 14 |
| C# | 116 | 其他 | < 10 各 |

**主流后端开发语言全覆盖**；含 IaC（Terraform / Dockerfile / YAML）规则；含智能合约（Solidity）规则。

### 4.2 OWASP Top 10 2021 覆盖

| 分类 | 规则数 | 说明 |
|------|-------|------|
| **A03 注入** | **493** | SQL/命令/XSS/XXE/SSTI 等 |
| A02 加密失败 | 246 | 弱算法、明文传输、硬编码密钥 |
| **A01 访问控制** | **205** | IDOR / CSRF / 越权 |
| **A07 认证失败** | **205** | 弱密码、会话固定、未认证接口 |
| A04 不安全设计 | 119 | 业务逻辑缺陷 |
| A08 数据完整性 | 81 | 反序列化、签名缺失 |
| A05 安全配置 | 78 | 默认配置、调试模式 |
| A10 SSRF | 39 | 服务端请求伪造 |
| A09 日志监控 | 30 | 日志注入、敏感信息泄露 |
| A06 易受攻击组件 | 3 | 主要由依赖扫描工具覆盖 |
| 未映射 | 539 | 不在 OWASP Top 10，如内存安全、加密细分等 |

### 4.3 CWE 弱点分类

- **333 个不同 CWE** 类别（在业界 SAST 工具的覆盖范围内属于较好水平）
- 涵盖 OWASP Top 10 全部分类
- 每个 CWE 都有一张"概念卡片"，可作为漏洞知识库使用

**Top 5 漏洞类型（按规则数）：**
| CWE | 名称 | 规则数 |
|-----|------|--------|
| CWE-79 | XSS（跨站脚本）| 130 |
| CWE-798 | 硬编码凭据 | 120 |
| CWE-89 | SQL 注入 | 82 |
| CWE-1220 | 访问控制粒度不足 | 73 |
| CWE-78 | OS 命令注入 | 70 |

### 4.4 技术栈/框架（来自 Semgrep technology 标签）

每条规则可标注其针对的具体技术栈，覆盖范围包括：

- **Java 生态**：Spring / Spring Boot / Hibernate / MyBatis / JPA / JDBC / Tomcat / Jetty / Struts
- **Python 生态**：Django / Flask / FastAPI
- **JS 生态**：Express / NestJS / React / Vue / Angular
- **其他**：Rails / Laravel / .NET / Node.js / Kubernetes / Docker

### 4.5 严重等级分布

| 严重等级 | 规则数 |
|---------|-------|
| WARNING / warning | 1,212 |
| ERROR / error | 693 |
| INFO | 102 |
| recommendation | 17 |
| MEDIUM | 8 |
| 未标注 | 6 |

> 注：因 Semgrep 与 CodeQL 严重等级体系不同（大小写不一致、值不同），保留原始值。

### 4.6 辅助源覆盖

辅助源不直接定义新规则，而是为每个 CWE 提供"业界共识"的交叉验证：

| 辅助源 | 挂载条目总数 |
|--------|-----------|
| ZAP（DAST 规则）| 130 |
| Burp Suite | 306 |
| AWVS T1（高价值案例）| 8,681 |

含辅助源的概念卡片 148 张；剩 185 张是 Semgrep / CodeQL 独有的细分 CWE（DAST 工具不覆盖）。

---

## 五、合并去重策略

为避免规则重复，采用**严格匹配**策略合并 Semgrep 和 CodeQL 的规则：

**两条规则合并的充分条件**（必须全部满足）：
1. **相同 CWE**（已规范化，CWE-089 与 CWE-89 视为同一）
2. **相同主语言**
3. **规则名 token 化后 Jaccard 相似度 ≥ 0.6**

**效果**：2,510 条原始规则 → 2,038 条最终规则（472 条重复被合并）

**为什么选严格匹配**：
- 误合（把不同代码模式合并）的代价 = 永久丢失检测精度
- 漏合（同模式没合上）的代价 = 数据稍冗余，每条仍可用
- 选稳的，留 5-10% 冗余比丢失精度好

---

## 六、应用场景

### 6.1 AI Agent 代码审计

AI Agent 扫描 Java 项目时，加载所有 `primary_language="java"` 的规则（270 条）作为检测清单，逐条对照代码语义判断是否触发。

### 6.2 跨工具验证

当某条 SQL 注入规则触发，可立即调出 `concept_cards["CWE-89"]`，看到：
- Burp 对该漏洞的官方描述（用于报告）
- ZAP 对应的 DAST 规则（用于动态验证联动）
- AWVS 中真实出现过的 923 条 CVE 案例（用于评估实战影响）

### 6.3 覆盖盲点分析

按 CWE 维度分析现有自研规则与 master_rules.json 的差集，可识别：
- 应补的漏洞类型
- 应删的 AI 幻觉规则（不存在于任何权威工具）

### 6.4 OWASP 合规审计

按 `owasp_top10_2021` 字段直接生成 OWASP Top 10 各类别的检测覆盖度报告。

---

## 七、数据来源透明度

每条规则都通过 `primary_sources` 字段记录原始出处，可追溯到具体工具的具体规则文件：

```json
"primary_sources": [
  {
    "tool": "CodeQL",
    "id": "java/spring-disabled-csrf-protection",
    "source_path": "java/ql/src/Security/CWE/CWE-352/SpringCSRFProtection.ql"
  }
]
```

**做到「每一条规则都能追溯到业界权威工具的原始定义」**，杜绝凭空生成。

---

## 八、价值小结

| 维度 | 改造前（397 条 AI 规则）| 改造后（master_rules.json）|
|------|----------------------|--------------------------|
| 规则总数 | 397 | **2,038** |
| 权威来源 | 无 | **5 个业界主流工具** |
| CWE 覆盖 | 无标注 | **333 个 CWE** |
| OWASP 映射 | 无 | **Top 10 全覆盖** |
| 支持语言 | Java 为主 | **28 种语言** |
| 可溯源 | 无 | **每条规则有 source_path** |
| 跨工具验证 | 无 | **每 CWE 有 ZAP/Burp/AWVS 交叉证据** |
| 真实案例 | 无 | **8,681 条 CVE/产品级案例** |

---

## 九、后续工作

1. **规则筛选**：从 2,038 条中按目标语言/框架/严重等级筛出真正要纳入扫描的子集
2. **中文化**：为高优先级规则补充中文描述与修复建议
3. **AI Agent 接入**：把 master_rules.json 作为 AI Agent system prompt 的规则清单源
4. **定期更新**：5 个上游工具每月有规则更新，建立每月自动同步机制
