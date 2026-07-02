# V15 Secure Coding and Architecture — AI 扫描规则库

> **来源**: OWASP Application Security Verification Standard 5.0.0  
> **官方源文件**: [0x24-V15-Secure-Coding-and-Architecture.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
> **License**: CC BY-SA 4.0  
> **本章中文类别**: 安全编码与架构 — 反序列化、内存安全、SBOM、威胁建模  
> **引用格式**: `v5.0.0-<chapter>.<section>.<requirement>` (官方约定)

## Control Objective (官方原文)

> Many ASVS requirements either relate to a particular area of security, such as authentication or authorization, or pertain to a particular type of application functionality, such as logging or file handling. This chapter provides general security requirements to consider when designing and developing applications. These requirements focus not only on clean architecture and code quality but also on specific architecture and coding practices necessary for application security.

---

## V15.1 Secure Coding and Architecture Documentation

**官方章节链接**: [V15.1 Secure Coding and Architecture Documentation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md#v151-secure-coding-and-architecture-documentation)

### v5.0.0-15.1.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that application documentation defines risk based remediation time frames for 3rd party component versions with vulnerabilities and for updating libraries in general, to minimize the risk from these components.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.1.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-1-1
asvs_ref: v5.0.0-15.1.1
level: L1
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.1.1] Verify that application documentation defines risk based remediation time frames for 3rd party component versions with vulnerabilities and for updating libraries in general, to minimize the risk from these components.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.1.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that an inventory catalog, such as software bill of materials (SBOM), is maintained of all third-party libraries in use, including verifying that components come from pre-defined, trusted, and continually maintained repositories.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.1.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-1-2
asvs_ref: v5.0.0-15.1.2
level: L2
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.1.2] Verify that an inventory catalog, such as software bill of materials (SBOM), is maintained of all third-party libraries in use, including verifying that components come from pre-defined, trusted, and continually maintained repositories.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.1.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application documentation identifies functionality which is time-consuming or resource-demanding. This must include how to prevent a loss of availability due to overusing this functionality and how to avoid a situation where building a response takes longer than the consumer's timeout. Potential defenses may include asynchronous processing, using queues, and limiting parallel processes per user and per application.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.1.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-1-3
asvs_ref: v5.0.0-15.1.3
level: L2
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.1.3] Verify that the application documentation identifies functionality which is time-consuming or resource-demanding. This must include how to prevent a loss of availability due to overusing this functionality and how to avoid a situation where building a response takes longer than the consumer's timeout. Potential defenses may include asynchronous processing, using queues, and limiting parallel processes per user and per application.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.1.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that application documentation highlights third-party libraries which are considered to be "risky components".

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.1.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-1-4
asvs_ref: v5.0.0-15.1.4
level: L3
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.1.4] Verify that application documentation highlights third-party libraries which are considered to be "risky components".
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.1.5  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that application documentation highlights parts of the application where "dangerous functionality" is being used.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.1.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-1-5
asvs_ref: v5.0.0-15.1.5
level: L3
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.1.5] Verify that application documentation highlights parts of the application where "dangerous functionality" is being used.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

## V15.2 Security Architecture and Dependencies

**官方章节链接**: [V15.2 Security Architecture and Dependencies](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md#v152-security-architecture-and-dependencies)

### v5.0.0-15.2.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application only contains components which have not breached the documented update and remediation time frames.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.2.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-2-1
asvs_ref: v5.0.0-15.2.1
level: L1
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.2.1] Verify that the application only contains components which have not breached the documented update and remediation time frames.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.2.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application has implemented defenses against loss of availability due to functionality which is time-consuming or resource-demanding, based on the documented security decisions and strategies for this.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.2.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-2-2
asvs_ref: v5.0.0-15.2.2
level: L2
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.2.2] Verify that the application has implemented defenses against loss of availability due to functionality which is time-consuming or resource-demanding, based on the documented security decisions and strategies for this.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.2.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the production environment only includes functionality that is required for the application to function, and does not expose extraneous functionality such as test code, sample snippets, and development functionality.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.2.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-2-3
asvs_ref: v5.0.0-15.2.3
level: L2
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.2.3] Verify that the production environment only includes functionality that is required for the application to function, and does not expose extraneous functionality such as test code, sample snippets, and development functionality.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.2.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that third-party components and all of their transitive dependencies are included from the expected repository, whether internally owned or an external source, and that there is no risk of a dependency confusion attack.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.2.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-2-4
asvs_ref: v5.0.0-15.2.4
level: L3
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.2.4] Verify that third-party components and all of their transitive dependencies are included from the expected repository, whether internally owned or an external source, and that there is no risk of a dependency confusion attack.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.2.5  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the application implements additional protections around parts of the application which are documented as containing "dangerous functionality" or using third-party libraries considered to be "risky components". This could include techniques such as sandboxing, encapsulation, containerization or network level isolation to delay and deter attackers who compromise one part of an application from pivoting elsewhere in the application.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.2.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-2-5
asvs_ref: v5.0.0-15.2.5
level: L3
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.2.5] Verify that the application implements additional protections around parts of the application which are documented as containing "dangerous functionality" or using third-party libraries considered to be "risky components". This could include techniques such as sandboxing, encapsulation, containerization or network level isolation to delay and deter attackers who compromise one part of an application from pivoting elsewhere in the application.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

## V15.3 Defensive Coding

**官方章节链接**: [V15.3 Defensive Coding](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md#v153-defensive-coding)

### v5.0.0-15.3.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application only returns the required subset of fields from a data object. For example, it should not return an entire data object, as some individual fields should not be accessible to users.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.3.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-3-1
asvs_ref: v5.0.0-15.3.1
level: L1
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.3.1] Verify that the application only returns the required subset of fields from a data object. For example, it should not return an entire data object, as some individual fields should not be accessible to users.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.3.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that where the application backend makes calls to external URLs, it is configured to not follow redirects unless it is intended functionality.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.3.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-3-2
asvs_ref: v5.0.0-15.3.2
level: L2
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.3.2] Verify that where the application backend makes calls to external URLs, it is configured to not follow redirects unless it is intended functionality.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.3.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application has countermeasures to protect against mass assignment attacks by limiting allowed fields per controller and action, e.g., it is not possible to insert or update a field value when it was not intended to be part of that action.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.3.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-3-3
asvs_ref: v5.0.0-15.3.3
level: L2
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.3.3] Verify that the application has countermeasures to protect against mass assignment attacks by limiting allowed fields per controller and action, e.g., it is not possible to insert or update a field value when it was not intended to be part of that action.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.3.4  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that all proxying and middleware components transfer the user's original IP address correctly using trusted data fields that cannot be manipulated by the end user, and the application and web server use this correct value for logging and security decisions such as rate limiting, taking into account that even the original IP address may not be reliable due to dynamic IPs, VPNs, or corporate firewalls.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.3.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-3-4
asvs_ref: v5.0.0-15.3.4
level: L2
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.3.4] Verify that all proxying and middleware components transfer the user's original IP address correctly using trusted data fields that cannot be manipulated by the end user, and the application and web server use this correct value for logging and security decisions such as rate limiting, taking into account that even the original IP address may not be reliable due to dynamic IPs, VPNs, or corporate firewalls.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.3.5  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application explicitly ensures that variables are of the correct type and performs strict equality and comparator operations. This is to avoid type juggling or type confusion vulnerabilities caused by the application code making an assumption about a variable type.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.3.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-3-5
asvs_ref: v5.0.0-15.3.5
level: L2
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.3.5] Verify that the application explicitly ensures that variables are of the correct type and performs strict equality and comparator operations. This is to avoid type juggling or type confusion vulnerabilities caused by the application code making an assumption about a variable type.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.3.6  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that JavaScript code is written in a way that prevents prototype pollution, for example, by using Set() or Map() instead of object literals.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.3.6)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-3-6
asvs_ref: v5.0.0-15.3.6
level: L2
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.3.6] Verify that JavaScript code is written in a way that prevents prototype pollution, for example, by using Set() or Map() instead of object literals.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.3.7  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application has defenses against HTTP parameter pollution attacks, particularly if the application framework makes no distinction about the source of request parameters (query string, body parameters, cookies, or header fields).

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.3.7)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-3-7
asvs_ref: v5.0.0-15.3.7
level: L2
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.3.7] Verify that the application has defenses against HTTP parameter pollution attacks, particularly if the application framework makes no distinction about the source of request parameters (query string, body parameters, cookies, or header fields).
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

## V15.4 Safe Concurrency

**官方章节链接**: [V15.4 Safe Concurrency](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md#v154-safe-concurrency)

### v5.0.0-15.4.1  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that shared objects in multi-threaded code (such as caches, files, or in-memory objects accessed by multiple threads) are accessed safely by using thread-safe types and synchronization mechanisms like locks or semaphores to avoid race conditions and data corruption.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.4.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-4-1
asvs_ref: v5.0.0-15.4.1
level: L3
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.4.1] Verify that shared objects in multi-threaded code (such as caches, files, or in-memory objects accessed by multiple threads) are accessed safely by using thread-safe types and synchronization mechanisms like locks or semaphores to avoid race conditions and data corruption.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.4.2  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that checks on a resource's state, such as its existence or permissions, and the actions that depend on them are performed as a single atomic operation to prevent time-of-check to time-of-use (TOCTOU) race conditions. For example, checking if a file exists before opening it, or verifying a user’s access before granting it.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.4.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-4-2
asvs_ref: v5.0.0-15.4.2
level: L3
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.4.2] Verify that checks on a resource's state, such as its existence or permissions, and the actions that depend on them are performed as a single atomic operation to prevent time-of-check to time-of-use (TOCTOU) race conditions. For example, checking if a file exists before opening it, or verifying a user’s access before granting it.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.4.3  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that locks are used consistently to avoid threads getting stuck, whether by waiting on each other or retrying endlessly, and that locking logic stays within the code responsible for managing the resource to ensure locks cannot be inadvertently or maliciously modified by external classes or code.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.4.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-4-3
asvs_ref: v5.0.0-15.4.3
level: L3
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.4.3] Verify that locks are used consistently to avoid threads getting stuck, whether by waiting on each other or retrying endlessly, and that locking logic stays within the code responsible for managing the resource to ensure locks cannot be inadvertently or maliciously modified by external classes or code.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```

### v5.0.0-15.4.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that resource allocation policies prevent thread starvation by ensuring fair access to resources, such as by leveraging thread pools, allowing lower-priority threads to proceed within a reasonable timeframe.

**出处**: [0x24-V15-Secure-Coding-and-Architecture.md (v5.0.0-15.4.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V15-15-4-4
asvs_ref: v5.0.0-15.4.4
level: L3
category: V15 Secure Coding and Architecture
intent: |
  [ASVS v5.0.0-15.4.4] Verify that resource allocation policies prevent thread starvation by ensuring fair access to resources, such as by leveraging thread pools, allowing lower-priority threads to proceed within a reasonable timeframe.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
license: CC BY-SA 4.0
```


---
*本章共 21 条 ASVS 需求，全部来自 [0x24-V15-Secure-Coding-and-Architecture.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)*