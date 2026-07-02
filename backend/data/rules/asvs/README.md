# OWASP ASVS 5.0.0 — AI 安全扫描规则库

完全派生自 OWASP Application Security Verification Standard v5.0.0 的可机读规则库，
所有规则原文逐字摘自 [OWASP/ASVS](https://github.com/OWASP/ASVS) 官方仓库 v5.0.0 标签，
共 **345 条需求** 跨 **17 章**，可直接喂给 AI 扫描引擎作为 `intent` 字段使用。

---

## 一、权威出处（必读）

| 字段 | 值 |
|---|---|
| 标准名称 | OWASP Application Security Verification Standard |
| 版本 | **5.0.0** |
| 发布日期 | 2025-05-30（Global AppSec EU Barcelona 现场发布） |
| 许可证 | Creative Commons BY-SA 4.0 — [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| 版权方 | © OWASP Foundation |
| 需求总数 | 345 |
| 章节数 | 17 |
| 引用格式 | `v5.0.0-<chapter>.<section>.<requirement>` （ASVS 官方约定） |

### 一手数据源

- **项目主页**: <https://owasp.org/www-project-application-security-verification-standard/>
- **官方仓库**: <https://github.com/OWASP/ASVS>
- **v5.0.0 标签**: <https://github.com/OWASP/ASVS/tree/v5.0.0>
- **v5.0.0 源 markdown 目录**（所有原文来自这里）: <https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en>
- **官方 PDF**: <https://github.com/OWASP/ASVS/raw/v5.0.0/5.0/OWASP_Application_Security_Verification_Standard_5.0.0_en.pdf>
- **v4.0.3 → v5.0.0 迁移映射**: <https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/mappings/mapping_v4.0.3_to_v5.0.0.yml> （已镜像到 `mappings/`）

### 解析方法（可复现）

本规则库的 345 条需求由 `parse_asvs.py` 直接解析自上述 GitHub 仓库 `5.0/en/0x10-V1-...md ~ 0x26-V17-WebRTC.md` 17 个文件中的需求表格（markdown 三列表：`# / Description / Level`）。任何人都可以重跑脚本复现，验证条文未被改动。

```bash
git clone --depth 1 --branch v5.0.0 https://github.com/OWASP/ASVS.git
python3 parse_asvs.py   # → asvs_v5.json，345 条
```

---

## 二、规则库目录结构

```
asvs-rules/
├── README.md                    # 本文件（总览 + 出处）
├── INDEX.md                     # 主索引，含全部 345 条需求一览表
├── asvs_v5.json                 # 机读 JSON（脚本生成，可直接给扫描引擎加载）
├── chapters/                    # 每章一份详细 MD（含 AI 规则 YAML 片段）
│   ├── V01-Encoding-and-Sanitization.md          (30 reqs)
│   ├── V02-Validation-and-Business-Logic.md      (13 reqs)
│   ├── V03-Web-Frontend-Security.md              (31 reqs)
│   ├── V04-API-and-Web-Service.md                (16 reqs)
│   ├── V05-File-Handling.md                      (13 reqs)
│   ├── V06-Authentication.md                     (47 reqs)
│   ├── V07-Session-Management.md                 (19 reqs)
│   ├── V08-Authorization.md                      (13 reqs)
│   ├── V09-Self-contained-Tokens.md              ( 7 reqs)
│   ├── V10-OAuth-and-OIDC.md                     (36 reqs)
│   ├── V11-Cryptography.md                       (24 reqs)
│   ├── V12-Secure-Communication.md               (12 reqs)
│   ├── V13-Configuration.md                      (21 reqs)
│   ├── V14-Data-Protection.md                    (13 reqs)
│   ├── V15-Secure-Coding-and-Architecture.md     (21 reqs)
│   ├── V16-Security-Logging-and-Error-Handling.md(17 reqs)
│   └── V17-WebRTC.md                             (12 reqs)
└── mappings/                    # 官方版本映射（镜像自 ASVS 仓库 mappings/）
    ├── mapping_v4.0.3_to_v5.0.0.yml
    └── mapping_v5.0.0_to_v4.0.3.yml
```

---

## 三、单条规则示例（含完整出处链路）

以 IDOR/BOLA 检测规则为例，每条需求在章节文件中长这样：

```yaml
id: SEC-V8-8-2-2
asvs_ref: v5.0.0-8.2.2
level: L1
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.2.2] Verify that the application ensures that data-specific
  access is restricted to consumers with explicit permissions to specific
  data items to mitigate insecure direct object reference (IDOR) and
  broken object level authorization (BOLA).
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```

`intent` 字段中 `[ASVS v5.0.0-8.2.2]` 之后的文字**逐字**来自官方 markdown 表格的 Description 列；
`source` 直链官方源文件；
合规审计或代码评审追溯时点开链接即可对照原文。

---

## 四、三个 Verification Levels

ASVS 把每条需求分了 L1 / L2 / L3 三档，**这不是优先级，而是适用场景**（出处：v5.0.0 PDF 第 3 章 *What is the ASVS*）：

| Level | 适用场景 |
|---|---|
| **L1** | 基础保障，所有应用都应满足；可纯黑盒渗透测试验证 |
| **L2** | 处理敏感数据的应用（B2B SaaS、企业内系统、医疗、金融常见档位） |
| **L3** | 高价值/高威胁应用（军方、医疗核心、金融核心、关键基础设施） |

AI 扫描引擎建议把 L1 设为默认必扫，L2/L3 按项目类型开关。

---

## 五、与你现有审计流水线如何对接

如果你已经有按 Controller endpoint 分级 (P0/P1/P2) 的审计流水线，建议这样融合：

1. **每条 AI 扫描规则**反向引用一条或多条 ASVS ref：
   ```yaml
   id: SEC-SQLI-MYBATIS-DOLLAR
   asvs_refs: [v5.0.0-1.2.4]
   triggers: [endpoint, file:*Mapper.xml]
   ```
2. **审计报告**输出时，每个 finding 都带上 `asvs_ref` 字段，合规人员可一键追溯 OWASP 原文。
3. **P0/P1/P2 分级**与 ASVS L1/L2/L3 是**正交维度**（一个看业务风险，一个看适用基线），建议两者都标。
4. 跨版本工作时用 `mappings/` 下的官方映射文件，避免自己写错。

---

## 六、合规与署名

- 本规则库**包含**的 ASVS 原文均受 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 保护。
- 你**可以**：复制、修改、商用、分发，但**必须**保留：
  1. 署名 **© OWASP Foundation**
  2. 链回原作品 <https://owasp.org/www-project-application-security-verification-standard/>
  3. 衍生作品采用相同的 CC BY-SA 4.0 许可（**ShareAlike** 条款）
- 本规则库中**新增**的字段（`id`、`category`（中文）、`intent` 前缀、目录结构）由用户自行决定授权，但因混入了 CC BY-SA 4.0 内容，整体派生作品**必须**也采用 CC BY-SA 4.0。

---

## 七、版本更新流程

ASVS 主分支会继续演进。当 v5.x.x 发布新版本时：

```bash
cd /tmp && rm -rf asvs-v5
git clone --depth 1 --branch v5.0.X https://github.com/OWASP/ASVS.git asvs-v5
python3 parse_asvs.py
python3 gen_asvs_rules.py
```

也可关注 OWASP 官方公告：<https://owasp.org/blog/>。

---

## 八、相关权威标准（出处可考的交叉引用）

每章末尾保留了 ASVS 官方给出的 **References** 段（逐条镜像自源文件，未改动）。它们指向更细粒度的权威材料：

- **OWASP Web Security Testing Guide (WSTG)** — <https://owasp.org/www-project-web-security-testing-guide/>
- **OWASP Cheat Sheet Series** — <https://cheatsheetseries.owasp.org/>
- **OWASP Top 10** — <https://owasp.org/Top10/>
- **OWASP API Security Top 10** — <https://owasp.org/API-Security/>
- **NIST SP 800-63B (Digital Identity)** — <https://pages.nist.gov/800-63-3/sp800-63b.html>
- **CWE (Common Weakness Enumeration)** — <https://cwe.mitre.org/>
- **CVE** — <https://www.cve.org/>

这些都是行业内**已被审计/法规认可**的来源，与 ASVS 互相印证使用。
