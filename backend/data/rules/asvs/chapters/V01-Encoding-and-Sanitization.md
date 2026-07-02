# V1 Encoding and Sanitization — AI 扫描规则库

> **来源**: OWASP Application Security Verification Standard 5.0.0  
> **官方源文件**: [0x10-V1-Encoding-and-Sanitization.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
> **License**: CC BY-SA 4.0  
> **本章中文类别**: 注入与编码 — SQL/NoSQL/LDAP/XPath/XML/正则注入、XSS、SSRF、XXE  
> **引用格式**: `v5.0.0-<chapter>.<section>.<requirement>` (官方约定)

## Control Objective (官方原文)

> This chapter addresses the most common web application security weaknesses related to the unsafe processing of untrusted data. Such weaknesses can result in various technical vulnerabilities, where untrusted data is interpreted according to the syntax rules of the relevant interpreter. For modern web applications, it is always best to use safer APIs, such as parameterized queries, auto-escaping, or templating frameworks. Otherwise, carefully performed output encoding, escaping, or sanitization becomes critical to the application's security. Input validation serves as a defense-in-depth mechanism to protect against unexpected or dangerous content. However, since its primary purpose is to ensure that incoming content matches functional and business expectations, requirements related to this can be found in the "Validation and Business Logic" chapter.

---

## V1.1 Encoding and Sanitization Architecture

**官方章节链接**: [V1.1 Encoding and Sanitization Architecture](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md#v11-encoding-and-sanitization-architecture)

### v5.0.0-1.1.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that input is decoded or unescaped into a canonical form only once, it is only decoded when encoded data in that form is expected, and that this is done before processing the input further, for example it is not performed after input validation or sanitization.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.1.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-1-1
asvs_ref: v5.0.0-1.1.1
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.1.1] Verify that input is decoded or unescaped into a canonical form only once, it is only decoded when encoded data in that form is expected, and that this is done before processing the input further, for example it is not performed after input validation or sanitization.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.1.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application performs output encoding and escaping either as a final step before being used by the interpreter for which it is intended or by the interpreter itself.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.1.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-1-2
asvs_ref: v5.0.0-1.1.2
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.1.2] Verify that the application performs output encoding and escaping either as a final step before being used by the interpreter for which it is intended or by the interpreter itself.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

## V1.2 Injection Prevention

**官方章节链接**: [V1.2 Injection Prevention](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md#v12-injection-prevention)

### v5.0.0-1.2.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that output encoding for an HTTP response, HTML document, or XML document is relevant for the context required, such as encoding the relevant characters for HTML elements, HTML attributes, HTML comments, CSS, or HTTP header fields, to avoid changing the message or document structure.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.2.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-2-1
asvs_ref: v5.0.0-1.2.1
level: L1
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.2.1] Verify that output encoding for an HTTP response, HTML document, or XML document is relevant for the context required, such as encoding the relevant characters for HTML elements, HTML attributes, HTML comments, CSS, or HTTP header fields, to avoid changing the message or document structure.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.2.2  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that when dynamically building URLs, untrusted data is encoded according to its context (e.g., URL encoding or base64url encoding for query or path parameters). Ensure that only safe URL protocols are permitted (e.g., disallow javascript: or data:).

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.2.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-2-2
asvs_ref: v5.0.0-1.2.2
level: L1
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.2.2] Verify that when dynamically building URLs, untrusted data is encoded according to its context (e.g., URL encoding or base64url encoding for query or path parameters). Ensure that only safe URL protocols are permitted (e.g., disallow javascript: or data:).
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.2.3  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that output encoding or escaping is used when dynamically building JavaScript content (including JSON), to avoid changing the message or document structure (to avoid JavaScript and JSON injection).

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.2.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-2-3
asvs_ref: v5.0.0-1.2.3
level: L1
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.2.3] Verify that output encoding or escaping is used when dynamically building JavaScript content (including JSON), to avoid changing the message or document structure (to avoid JavaScript and JSON injection).
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.2.4  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks. This is also relevant when writing stored procedures.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.2.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-2-4
asvs_ref: v5.0.0-1.2.4
level: L1
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.2.4] Verify that data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks. This is also relevant when writing stored procedures.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.2.5  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application protects against OS command injection and that operating system calls use parameterized OS queries or use contextual command line output encoding.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.2.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-2-5
asvs_ref: v5.0.0-1.2.5
level: L1
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.2.5] Verify that the application protects against OS command injection and that operating system calls use parameterized OS queries or use contextual command line output encoding.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.2.6  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application protects against LDAP injection vulnerabilities, or that specific security controls to prevent LDAP injection have been implemented.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.2.6)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-2-6
asvs_ref: v5.0.0-1.2.6
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.2.6] Verify that the application protects against LDAP injection vulnerabilities, or that specific security controls to prevent LDAP injection have been implemented.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.2.7  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application is protected against XPath injection attacks by using query parameterization or precompiled queries.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.2.7)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-2-7
asvs_ref: v5.0.0-1.2.7
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.2.7] Verify that the application is protected against XPath injection attacks by using query parameterization or precompiled queries.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.2.8  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that LaTeX processors are configured securely (such as not using the "--shell-escape" flag) and an allowlist of commands is used to prevent LaTeX injection attacks.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.2.8)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-2-8
asvs_ref: v5.0.0-1.2.8
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.2.8] Verify that LaTeX processors are configured securely (such as not using the "--shell-escape" flag) and an allowlist of commands is used to prevent LaTeX injection attacks.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.2.9  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application escapes special characters in regular expressions (typically using a backslash) to prevent them from being misinterpreted as metacharacters.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.2.9)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-2-9
asvs_ref: v5.0.0-1.2.9
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.2.9] Verify that the application escapes special characters in regular expressions (typically using a backslash) to prevent them from being misinterpreted as metacharacters.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.2.10  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the application is protected against CSV and Formula Injection. The application must follow the escaping rules defined in RFC 4180 sections 2.6 and 2.7 when exporting CSV content. Additionally, when exporting to CSV or other spreadsheet formats (such as XLS, XLSX, or ODF), special characters (including '=', '+', '-', '@', '\t' (tab), and '\0' (null character)) must be escaped with a single quote if they appear as the first character in a field value.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.2.10)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-2-10
asvs_ref: v5.0.0-1.2.10
level: L3
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.2.10] Verify that the application is protected against CSV and Formula Injection. The application must follow the escaping rules defined in RFC 4180 sections 2.6 and 2.7 when exporting CSV content. Additionally, when exporting to CSV or other spreadsheet formats (such as XLS, XLSX, or ODF), special characters (including '=', '+', '-', '@', '\t' (tab), and '\0' (null character)) must be escaped with a single quote if they appear as the first character in a field value.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

## V1.3 Sanitization

**官方章节链接**: [V1.3 Sanitization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md#v13-sanitization)

### v5.0.0-1.3.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that all untrusted HTML input from WYSIWYG editors or similar is sanitized using a well-known and secure HTML sanitization library or framework feature.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.3.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-3-1
asvs_ref: v5.0.0-1.3.1
level: L1
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.3.1] Verify that all untrusted HTML input from WYSIWYG editors or similar is sanitized using a well-known and secure HTML sanitization library or framework feature.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.3.2  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application avoids the use of eval() or other dynamic code execution features such as Spring Expression Language (SpEL). Where there is no alternative, any user input being included must be sanitized before being executed.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.3.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-3-2
asvs_ref: v5.0.0-1.3.2
level: L1
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.3.2] Verify that the application avoids the use of eval() or other dynamic code execution features such as Spring Expression Language (SpEL). Where there is no alternative, any user input being included must be sanitized before being executed.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.3.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that data being passed to a potentially dangerous context is sanitized beforehand to enforce safety measures, such as only allowing characters which are safe for this context and trimming input which is too long.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.3.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-3-3
asvs_ref: v5.0.0-1.3.3
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.3.3] Verify that data being passed to a potentially dangerous context is sanitized beforehand to enforce safety measures, such as only allowing characters which are safe for this context and trimming input which is too long.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.3.4  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that user-supplied Scalable Vector Graphics (SVG) scriptable content is validated or sanitized to contain only tags and attributes (such as draw graphics) that are safe for the application, e.g., do not contain scripts and foreignObject.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.3.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-3-4
asvs_ref: v5.0.0-1.3.4
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.3.4] Verify that user-supplied Scalable Vector Graphics (SVG) scriptable content is validated or sanitized to contain only tags and attributes (such as draw graphics) that are safe for the application, e.g., do not contain scripts and foreignObject.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.3.5  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application sanitizes or disables user-supplied scriptable or expression template language content, such as Markdown, CSS or XSL stylesheets, BBCode, or similar.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.3.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-3-5
asvs_ref: v5.0.0-1.3.5
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.3.5] Verify that the application sanitizes or disables user-supplied scriptable or expression template language content, such as Markdown, CSS or XSL stylesheets, BBCode, or similar.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.3.6  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application protects against Server-side Request Forgery (SSRF) attacks, by validating untrusted data against an allowlist of protocols, domains, paths and ports and sanitizing potentially dangerous characters before using the data to call another service.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.3.6)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-3-6
asvs_ref: v5.0.0-1.3.6
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.3.6] Verify that the application protects against Server-side Request Forgery (SSRF) attacks, by validating untrusted data against an allowlist of protocols, domains, paths and ports and sanitizing potentially dangerous characters before using the data to call another service.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.3.7  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application protects against template injection attacks by not allowing templates to be built based on untrusted input. Where there is no alternative, any untrusted input being included dynamically during template creation must be sanitized or strictly validated.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.3.7)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-3-7
asvs_ref: v5.0.0-1.3.7
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.3.7] Verify that the application protects against template injection attacks by not allowing templates to be built based on untrusted input. Where there is no alternative, any untrusted input being included dynamically during template creation must be sanitized or strictly validated.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.3.8  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application appropriately sanitizes untrusted input before use in Java Naming and Directory Interface (JNDI) queries and that JNDI is configured securely to prevent JNDI injection attacks.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.3.8)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-3-8
asvs_ref: v5.0.0-1.3.8
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.3.8] Verify that the application appropriately sanitizes untrusted input before use in Java Naming and Directory Interface (JNDI) queries and that JNDI is configured securely to prevent JNDI injection attacks.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.3.9  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application sanitizes content before it is sent to memcache to prevent injection attacks.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.3.9)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-3-9
asvs_ref: v5.0.0-1.3.9
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.3.9] Verify that the application sanitizes content before it is sent to memcache to prevent injection attacks.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.3.10  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that format strings which might resolve in an unexpected or malicious way when used are sanitized before being processed.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.3.10)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-3-10
asvs_ref: v5.0.0-1.3.10
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.3.10] Verify that format strings which might resolve in an unexpected or malicious way when used are sanitized before being processed.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.3.11  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application sanitizes user input before passing to mail systems to protect against SMTP or IMAP injection.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.3.11)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-3-11
asvs_ref: v5.0.0-1.3.11
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.3.11] Verify that the application sanitizes user input before passing to mail systems to protect against SMTP or IMAP injection.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.3.12  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that regular expressions are free from elements causing exponential backtracking, and ensure untrusted input is sanitized to mitigate ReDoS or Runaway Regex attacks.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.3.12)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-3-12
asvs_ref: v5.0.0-1.3.12
level: L3
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.3.12] Verify that regular expressions are free from elements causing exponential backtracking, and ensure untrusted input is sanitized to mitigate ReDoS or Runaway Regex attacks.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

## V1.4 Memory, String, and Unmanaged Code

**官方章节链接**: [V1.4 Memory, String, and Unmanaged Code](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md#v14-memory-string-and-unmanaged-code)

### v5.0.0-1.4.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application uses memory-safe string, safer memory copy and pointer arithmetic to detect or prevent stack, buffer, or heap overflows.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.4.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-4-1
asvs_ref: v5.0.0-1.4.1
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.4.1] Verify that the application uses memory-safe string, safer memory copy and pointer arithmetic to detect or prevent stack, buffer, or heap overflows.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.4.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that sign, range, and input validation techniques are used to prevent integer overflows.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.4.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-4-2
asvs_ref: v5.0.0-1.4.2
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.4.2] Verify that sign, range, and input validation techniques are used to prevent integer overflows.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.4.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that dynamically allocated memory and resources are released, and that references or pointers to freed memory are removed or set to null to prevent dangling pointers and use-after-free vulnerabilities.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.4.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-4-3
asvs_ref: v5.0.0-1.4.3
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.4.3] Verify that dynamically allocated memory and resources are released, and that references or pointers to freed memory are removed or set to null to prevent dangling pointers and use-after-free vulnerabilities.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

## V1.5 Safe Deserialization

**官方章节链接**: [V1.5 Safe Deserialization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md#v15-safe-deserialization)

### v5.0.0-1.5.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application configures XML parsers to use a restrictive configuration and that unsafe features such as resolving external entities are disabled to prevent XML eXternal Entity (XXE) attacks.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.5.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-5-1
asvs_ref: v5.0.0-1.5.1
level: L1
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.5.1] Verify that the application configures XML parsers to use a restrictive configuration and that unsafe features such as resolving external entities are disabled to prevent XML eXternal Entity (XXE) attacks.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.5.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that deserialization of untrusted data enforces safe input handling, such as using an allowlist of object types or restricting client-defined object types, to prevent deserialization attacks. Deserialization mechanisms that are explicitly defined as insecure must not be used with untrusted input.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.5.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-5-2
asvs_ref: v5.0.0-1.5.2
level: L2
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.5.2] Verify that deserialization of untrusted data enforces safe input handling, such as using an allowlist of object types or restricting client-defined object types, to prevent deserialization attacks. Deserialization mechanisms that are explicitly defined as insecure must not be used with untrusted input.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```

### v5.0.0-1.5.3  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that different parsers used in the application for the same data type (e.g., JSON parsers, XML parsers, URL parsers), perform parsing in a consistent way and use the same character encoding mechanism to avoid issues such as JSON Interoperability vulnerabilities or different URI or file parsing behavior being exploited in Remote File Inclusion (RFI) or Server-side Request Forgery (SSRF) attacks.

**出处**: [0x10-V1-Encoding-and-Sanitization.md (v5.0.0-1.5.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V1-1-5-3
asvs_ref: v5.0.0-1.5.3
level: L3
category: V1 Encoding and Sanitization
intent: |
  [ASVS v5.0.0-1.5.3] Verify that different parsers used in the application for the same data type (e.g., JSON parsers, XML parsers, URL parsers), perform parsing in a consistent way and use the same character encoding mechanism to avoid issues such as JSON Interoperability vulnerabilities or different URI or file parsing behavior being exploited in Remote File Inclusion (RFI) or Server-side Request Forgery (SSRF) attacks.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md
license: CC BY-SA 4.0
```


---
*本章共 30 条 ASVS 需求，全部来自 [0x10-V1-Encoding-and-Sanitization.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)*