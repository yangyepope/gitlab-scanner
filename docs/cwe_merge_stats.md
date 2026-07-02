# 五工具规则合并统计报告

生成时间：自动生成（基于 `data/*.json` 当前快照）

---

## 1. 来源规则统计

| 来源 | 工具 | 原始条目数 |
|------|------|----------|
| `data/zap_rules.json` | ZAP (Java scan rules) | 137 |
| `data/burp_issues.json` | Burp | 183 |
| `data/awvs_sast_useful.json` | AWVS (SAST-useful) | 12813 |
| `data/semgrep_rules.json` | Semgrep | 1689 |
| `data/codeql_rules.json` | CodeQL | 821 |
| | **合计** | **15643** |

## 2. 合并后规模

- 主表总行数：**334**
  - 唯一 CWE 数：333（21 父类 + 叶子）
    - 父类（category）：21
    - 叶子（leaf）：312
  - 未分类汇总桶（CWE-UNCLASSIFIED）：1
- 进入未分类桶的原始条目：**78**
- 总条目提及数（Q4=B 重复计数）：**17835**

## 3. 覆盖度分布（CWE 被多少家工具覆盖）

| 覆盖工具数 | CWE 数量 | 含义 |
|----------|---------|------|
| 5 | 28 | 全工具共识（权威必扫） |
| 4 | 24 | 四工具共识 |
| 3 | 45 | 三工具共识 |
| 2 | 62 | 双工具共识 |
| 1 | 174 | 独家覆盖 |

## 4. CWE 覆盖密度 Top 20（按提及次数）

| 排名 | CWE | 名称 | 是否父类 | OWASP | 严重等级 | 工具覆盖 | 提及总数 |
|------|-----|------|--------|-------|---------|---------|--------|
| 1 | CWE-79 | Improper Neutralization of Input During Web Page Generation  |  | A03 | High | 5/5 | 3864 |
| 2 | CWE-707 | Improper Neutralization | ✓ |  | Critical | 1/5 | 2212 |
| 3 | CWE-89 | Improper Neutralization of Special Elements used in an SQL C |  | A03 | Critical | 5/5 | 1039 |
| 4 | CWE-352 | Cross-Site Request Forgery (CSRF) |  | A01 | Critical | 5/5 | 834 |
| 5 | CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor |  | A01 | Critical | 5/5 | 729 |
| 6 | CWE-264 | CWE CATEGORY: Permissions, Privileges, and Access Controls | ✓ | A01 | Critical | 4/5 | 653 |
| 7 | CWE-22 | Improper Limitation of a Pathname to a Restricted Directory  |  | A01 | Critical | 4/5 | 620 |
| 8 | CWE-138 | Improper Neutralization of Special Elements | ✓ | A03 | Critical | 1/5 | 596 |
| 9 | CWE-434 | Unrestricted Upload of File with Dangerous Type |  | A04 | Critical | 3/5 | 545 |
| 10 | CWE-20 | Improper Input Validation | ✓ | A03 | Critical | 5/5 | 532 |
| 11 | CWE-94 | Improper Control of Generation of Code ('Code Injection') |  | A03 | Critical | 5/5 | 529 |
| 12 | CWE-798 | Use of Hard-coded Credentials |  | A07 | Critical | 3/5 | 280 |
| 13 | CWE-601 | URL Redirection to Untrusted Site ('Open Redirect') |  | A01 | High | 5/5 | 266 |
| 14 | CWE-502 | Deserialization of Untrusted Data |  | A08 | Critical | 5/5 | 243 |
| 15 | CWE-287 | Improper Authentication |  | A07 | Critical | 5/5 | 242 |
| 16 | CWE-918 | Server-Side Request Forgery (SSRF) |  | A10 | Critical | 5/5 | 242 |
| 17 | CWE-915 | Improperly Controlled Modification of Dynamically-Determined |  | A08 | Critical | 3/5 | 213 |
| 18 | CWE-119 | Improper Restriction of Operations within the Bounds of a Me | ✓ |  | Critical | 4/5 | 180 |
| 19 | CWE-862 | Missing Authorization |  | A01 | Critical | 3/5 | 166 |
| 20 | CWE-863 | Incorrect Authorization | ✓ | A01 | Critical | 3/5 | 165 |

## 5. OWASP Top 10 2021 提及分布

| OWASP | 类别 | 提及总数 |
|-------|------|---------|
| A01 | Broken Access Control | 3735 |
| A02 | Cryptographic Failures | 407 |
| A03 | Injection | 7098 |
| A04 | Insecure Design | 978 |
| A05 | Security Misconfiguration | 238 |
| A06 | Vulnerable Components | 5 |
| A07 | Auth Failures | 740 |
| A08 | Integrity Failures | 553 |
| A09 | Logging Failures | 40 |
| A10 | SSRF | 242 |

## 6. 行级严重等级分布（去重 CWE）

| 严重等级 | CWE 数量 |
|---------|---------|
| Critical | 60 |
| High | 158 |
| Medium | 99 |
| Low | 8 |
| Info | 8 |

## 7. 全工具共识 CWE（5 家都覆盖）

| CWE | 名称 | 严重等级 | 提及总数 |
|-----|------|---------|---------|
| CWE-79 | Improper Neutralization of Input During Web Page Generation  | High | 3864 |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL C | Critical | 1039 |
| CWE-352 | Cross-Site Request Forgery (CSRF) | Critical | 834 |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | Critical | 729 |
| CWE-20 | Improper Input Validation | Critical | 532 |
| CWE-94 | Improper Control of Generation of Code ('Code Injection') | Critical | 529 |
| CWE-601 | URL Redirection to Untrusted Site ('Open Redirect') | High | 266 |
| CWE-502 | Deserialization of Untrusted Data | Critical | 243 |
| CWE-287 | Improper Authentication | Critical | 242 |
| CWE-918 | Server-Side Request Forgery (SSRF) | Critical | 242 |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Co | Critical | 145 |
| CWE-319 | Cleartext Transmission of Sensitive Information | High | 111 |
| CWE-611 | Improper Restriction of XML External Entity Reference ('XXE' | Critical | 110 |
| CWE-444 | Inconsistent Interpretation of HTTP Requests ('HTTP Request/ | Critical | 50 |
| CWE-693 | Protection Mechanism Failure | Critical | 34 |
| CWE-16 | CWE CATEGORY: Configuration | High | 33 |
| CWE-829 | Inclusion of Functionality from Untrusted Control Sphere | Critical | 32 |
| CWE-345 | Insufficient Verification of Data Authenticity | Critical | 32 |
| CWE-311 | Missing Encryption of Sensitive Data | Critical | 28 |
| CWE-614 | Sensitive Cookie in HTTPS Session Without 'Secure' Attribute | High | 25 |
| CWE-284 | Improper Access Control | High | 24 |
| CWE-113 | Improper Neutralization of CRLF Sequences in HTTP Headers (' | High | 21 |
| CWE-942 | Permissive Cross-domain Policy with Untrusted Domains | High | 18 |
| CWE-776 | Improper Restriction of Recursive Entity References in DTDs  | High | 14 |
| CWE-598 | Information Exposure Through Query Strings in GET Request | Medium | 13 |
| CWE-643 | Improper Neutralization of Data within XPath Expressions ('X | High | 13 |
| CWE-91 | XML Injection (aka Blind XPath Injection) | Critical | 12 |
| CWE-1021 | Improper Restriction of Rendered UI Layers or Frames | High | 11 |

## 8. 四工具共识 CWE（4 家覆盖，缺 1 家）

| CWE | 名称 | 严重等级 | 提及总数 |
|-----|------|---------|---------|
| CWE-264 | CWE CATEGORY: Permissions, Privileges, and Access Controls | Critical | 653 |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory  | Critical | 620 |
| CWE-119 | Improper Restriction of Operations within the Bounds of a Me | Critical | 180 |
| CWE-400 | Uncontrolled Resource Consumption ('Resource Exhaustion') | Critical | 150 |
| CWE-327 | Use of a Broken or Risky Cryptographic Algorithm | High | 97 |
| CWE-116 | Improper Encoding or Escaping of Output | High | 96 |
| CWE-95 | Improper Neutralization of Directives in Dynamically Evaluat | Critical | 92 |
| CWE-326 | Inadequate Encryption Strength | Critical | 72 |
| CWE-384 | Session Fixation | Critical | 44 |
| CWE-73 | The software allows user input to control or influence paths | High | 44 |
| CWE-295 | Improper Certificate Validation | Critical | 42 |
| CWE-209 | Generation of Error Message Containing Sensitive Information | High | 40 |
| CWE-489 | Active Debug Code | High | 34 |
| CWE-134 | Use of Externally-Controlled Format String | Critical | 26 |
| CWE-1004 | Sensitive Cookie Without 'HttpOnly' Flag | High | 20 |
| CWE-538 | Insertion of Sensitive Information into Externally-Accessibl | High | 20 |
| CWE-23 | Relative Path Traversal | High | 16 |
| CWE-90 | Improper Neutralization of Special Elements used in an LDAP  | High | 13 |
| CWE-917 | Improper Neutralization of Special Elements used in an Expre | Critical | 10 |
| CWE-548 | Exposure of Information Through Directory Listing | Medium | 8 |
| CWE-749 | Exposed Dangerous Method or Function | Medium | 7 |
| CWE-441 | Unintended Proxy or Intermediary ('Confused Deputy') | High | 7 |
| CWE-1336 | Improper Neutralization of Special Elements Used in a Templa | Critical | 6 |
| CWE-1104 | Use of Unmaintained Third Party Components | High | 5 |

## 9. 各工具独家覆盖 CWE

### ZAP (6 个独家 CWE)

| CWE | 名称 | 该工具内提及数 |
|-----|------|------------|
| CWE-1295 |  | 1 |
| CWE-97 |  | 1 |
| CWE-550 |  | 1 |
| CWE-205 |  | 1 |
| CWE-651 |  | 1 |
| CWE-1230 |  | 1 |

### Burp (8 个独家 CWE)

| CWE | 名称 | 该工具内提及数 |
|-----|------|------------|
| CWE-159 | Failure to Sanitize Special Element | 24 |
| CWE-388 | Error Handling | 3 |
| CWE-233 | Improper Handling of Parameters | 2 |
| CWE-10 | ASP.NET Environment Issues | 1 |
| CWE-213 | Intentional Information Exposure | 1 |
| CWE-698 | Execution After Redirect (EAR) | 1 |
| CWE-15 | External Control of System or Configuration Setting | 1 |
| CWE-18 | Source Code | 1 |

### AWVS (12 个独家 CWE)

| CWE | 名称 | 该工具内提及数 |
|-----|------|------------|
| CWE-707 | Improper Neutralization | 2212 |
| CWE-138 | Improper Neutralization of Special Elements | 596 |
| CWE-288 |  | 19 |
| CWE-425 |  | 10 |
| CWE-1428 |  | 4 |
| CWE-19 |  | 4 |
| CWE-405 |  | 2 |
| CWE-75 |  | 1 |
| CWE-702 |  | 1 |
| CWE-211 |  | 1 |
| CWE-592 |  | 1 |
| CWE-305 |  | 1 |

### Semgrep (35 个独家 CWE)

| CWE | 名称 | 该工具内提及数 |
|-----|------|------------|
| CWE-1220 | Insufficient Granularity of Access Control | 108 |
| CWE-1188 | Initialization with an Insecure Default | 17 |
| CWE-778 | Insufficient Logging | 15 |
| CWE-841 | Improper Enforcement of Behavioral Workflow | 7 |
| CWE-706 | Use of Incorrectly-Resolved Name or Reference | 4 |
| CWE-682 | Incorrect Calculation | 4 |
| CWE-353 | Missing Support for Integrity Check | 3 |
| CWE-323 | Reusing a Nonce, Key Pair in Encryption | 3 |
| CWE-427 | Uncontrolled Search Path Element | 2 |
| CWE-668 | Exposure of Resource to Wrong Sphere | 2 |
| CWE-837 | Improper Enforcement of a Single, Unique Action | 2 |
| CWE-688 | Function Call With Incorrect Variable or Reference as Argume | 2 |
| CWE-223 | Omission of Security-relevant Information | 2 |
| CWE-262 | Not Using Password Aging | 2 |
| CWE-922 | Insecure Storage of Sensitive Information | 2 |
| ... | （省略剩余 20 个） | |

### CodeQL (113 个独家 CWE)

| CWE | 名称 | 该工具内提及数 |
|-----|------|------------|
| CWE-312 |  | 21 |
| CWE-730 |  | 19 |
| CWE-99 |  | 9 |
| CWE-208 |  | 9 |
| CWE-259 |  | 8 |
| CWE-827 |  | 8 |
| CWE-476 |  | 7 |
| CWE-131 |  | 7 |
| CWE-197 |  | 6 |
| CWE-805 |  | 6 |
| CWE-409 |  | 6 |
| CWE-315 |  | 6 |
| CWE-122 |  | 5 |
| CWE-681 |  | 5 |
| CWE-833 |  | 5 |
| ... | （省略剩余 98 个） | |

## 10. 未分类条目附录（按工具）

### ZAP (7 条)

- [Low] X-AspNet-Version Response Header
- [Info] User Agent Fuzzer
- [Info] Modern Web Application
- [Info] Authentication Request Identified
- [Info] Session Management Response Identified
- [Info] Verification Request Identified
- [Info] StatsPassiveScanner

### Burp (13 条)

- [Info] Content security policy: malformed syntax
- [Info] Content security policy: not enforced
- [Info] GraphQL endpoint found
- [Info] GraphQL endpoint discovered
- [Medium] Web cache deception
- [High] JWT self-signed JWK header supported
- [High] JWT weak HMAC secret
- [High] JWT arbitrary jku header supported
- [High] JWT arbitrary x5u header supported
- [Info] Extension generated issue
- [Info] Manually generated issue
- [Info] BCheck generated issue
- [Info] Bambda generated issue

### AWVS (22 条)

- [Medium] Apache HTTP Server DEPRECATED: Code Vulnerability (CVE-2015-3183)
- [Medium] Apache HTTP Server Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling') Vulnerability (CVE-2005-2088)
- [Critical] Apache HTTP Server Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling') Vulnerability (CVE-2022-36760)
- [Critical] Apache HTTP Server Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling') Vulnerability (CVE-2023-25690)
- [Medium] Apache Tomcat Data Processing Errors Vulnerability (CVE-2014-0227)
- [Medium] Apache Tomcat Numeric Errors Vulnerability (CVE-2014-0099)
- [Medium] Apache Tomcat Other Vulnerability (CVE-2005-2090)
- [High] Apache Traffic Server HTTP Request Smuggling Vulnerability (CVE-2020-17509 )
- [Critical] Atlassian Confluence Unauthenticated Remote Code Execution Vulnerability (CVE-2022-26134)
- [High] Client-Side Prototype Pollution
- [High] DataTables Prototype Pollution Vulnerability (CVE-2020-28458)
- [High] Envoy Proxy CVE-2023-27496 Vulnerability (CVE-2023-27496)
- [Critical] Handlebars Other Vulnerability (CVE-2021-23383)
- [Medium] Internet Information Services Other Vulnerability (CVE-2005-2089)
- [Critical] Lighttpd Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling') Vulnerability (CVE-2025-12642)
- [Medium] Lodash CVE-2018-16487 Vulnerability (CVE-2018-16487)
- [Critical] Lodash Other Vulnerability (CVE-2019-10744)
- [High] PrimeFaces 5.x Expression Language injection
- [High] Prototype pollution
- [Low] ReviveAdserver Other Vulnerability (CVE-2016-9471)
- [Medium] Squid Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling') Vulnerability (CVE-2023-46846)
- [Critical] Werkzeug WSGI Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling') Vulnerability (CVE-2022-29361)

### CodeQL (36 条)

- [Medium] Unsafe array for days of the year
- [High] Off-by-one in array access
- [High] Constant array overflow
- [High] Looks for use of a Swallow Everything empty catch block
- [Medium] Number of Solorigate-related method names is above the threshold
- [Medium] Number of Solorigate-related literals is above the threshold
- [Medium] Number of Solorigate-related hashes as literals is above the threshold
- [Medium] Number of Solorigate-related command names in enum is above the threshold
- [High] Detects a modified FNV function
- [Medium] ProcessName to hash function flow
- [Medium] Potential Timebomb
- [Medium] Potential dangerous use of native functions
- [High] XML deserialization with a type type derived from DataSet or DataTable
- [High] Unsafe type is used in data contract serializer
- [High] Defining a potentially unsafe XML serializer
- [Medium] Defining a class that inherits or has a property derived from the obsolete DataSet or DataTable types
- [High] Security sensitive JsonWebTokenHandler validations are disabled
- [High] Delegated security sensitive validations for JsonWebTokenHandler always return true, medium precision
- [Medium] Database call in loop
- [High] Template injection
- [High] Extension of standard query: Stored XSS (with TrackedNode)
- [High] Extension of standard query: Stored XSS
- [Medium] Information disclosure through postMessage
- [High] Taint-tracking to 'eval' calls (with path visualization)
- [High] Taint-tracking to 'eval' calls
- [High] Decoding after sanitization (generalized)
- [High] Decoding after sanitization
- [High] IDOR through request to backend service
- [High] Remote Form Flow Sources
- [High] 'exec' used
- [Medium] JWT encoding using empty key or algorithm
- [Medium] Cross Origin Resource Sharing(CORS) Policy Bypass
- [High] Weak or direct parameter references are used
- [High] Manually checking http verb instead of using built in rails routes and protections
- [Medium] Improper Memoization
- [Medium] JWT encoding using empty key or algorithm
