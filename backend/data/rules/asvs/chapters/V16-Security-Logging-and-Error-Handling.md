# V16 Security Logging and Error Handling — AI 扫描规则库

> **来源**: OWASP Application Security Verification Standard 5.0.0  
> **官方源文件**: [0x25-V16-Security-Logging-and-Error-Handling.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
> **License**: CC BY-SA 4.0  
> **本章中文类别**: 日志与错误处理 — 审计日志、错误信息、日志注入、不可篡改  
> **引用格式**: `v5.0.0-<chapter>.<section>.<requirement>` (官方约定)

## Control Objective (官方原文)

> Security logs are distinct from error or performance logs and are used to record security-relevant events such as authentication decisions, access control decisions, and attempts to bypass security controls, such as input validation or business logic validation. Their purpose is to support detection, response, and investigation by providing high-signal, structured data for analysis tools like SIEMs. Logs should not include sensitive personal data unless legally required, and any logged data must be protected as a high-value asset. Logging must not compromise privacy or system security. Applications must also fail securely, avoiding unnecessary disclosure or disruption. For detailed implementation guidance, refer to the OWASP Cheat Sheets in the references section.

---

## V16.1 Security Logging Documentation

**官方章节链接**: [V16.1 Security Logging Documentation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md#v161-security-logging-documentation)

### v5.0.0-16.1.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that an inventory exists documenting the logging performed at each layer of the application's technology stack, what events are being logged, log formats, where that logging is stored, how it is used, how access to it is controlled, and for how long logs are kept.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.1.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-1-1
asvs_ref: v5.0.0-16.1.1
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.1.1] Verify that an inventory exists documenting the logging performed at each layer of the application's technology stack, what events are being logged, log formats, where that logging is stored, how it is used, how access to it is controlled, and for how long logs are kept.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

## V16.2 General Logging

**官方章节链接**: [V16.2 General Logging](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md#v162-general-logging)

### v5.0.0-16.2.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that each log entry includes necessary metadata (such as when, where, who, what) that would allow for a detailed investigation of the timeline when an event happens.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.2.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-2-1
asvs_ref: v5.0.0-16.2.1
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.2.1] Verify that each log entry includes necessary metadata (such as when, where, who, what) that would allow for a detailed investigation of the timeline when an event happens.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

### v5.0.0-16.2.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that time sources for all logging components are synchronized, and that timestamps in security event metadata use UTC or include an explicit time zone offset. UTC is recommended to ensure consistency across distributed systems and to prevent confusion during daylight saving time transitions.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.2.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-2-2
asvs_ref: v5.0.0-16.2.2
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.2.2] Verify that time sources for all logging components are synchronized, and that timestamps in security event metadata use UTC or include an explicit time zone offset. UTC is recommended to ensure consistency across distributed systems and to prevent confusion during daylight saving time transitions.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

### v5.0.0-16.2.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application only stores or broadcasts logs to the files and services that are documented in the log inventory.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.2.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-2-3
asvs_ref: v5.0.0-16.2.3
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.2.3] Verify that the application only stores or broadcasts logs to the files and services that are documented in the log inventory.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

### v5.0.0-16.2.4  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that logs can be read and correlated by the log processor that is in use, preferably by using a common logging format.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.2.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-2-4
asvs_ref: v5.0.0-16.2.4
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.2.4] Verify that logs can be read and correlated by the log processor that is in use, preferably by using a common logging format.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

### v5.0.0-16.2.5  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that when logging sensitive data, the application enforces logging based on the data's protection level. For example, it may not be allowed to log certain data, such as credentials or payment details. Other data, such as session tokens, may only be logged by being hashed or masked, either in full or partially.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.2.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-2-5
asvs_ref: v5.0.0-16.2.5
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.2.5] Verify that when logging sensitive data, the application enforces logging based on the data's protection level. For example, it may not be allowed to log certain data, such as credentials or payment details. Other data, such as session tokens, may only be logged by being hashed or masked, either in full or partially.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

## V16.3 Security Events

**官方章节链接**: [V16.3 Security Events](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md#v163-security-events)

### v5.0.0-16.3.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that all authentication operations are logged, including successful and unsuccessful attempts. Additional metadata, such as the type of authentication or factors used, should also be collected.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.3.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-3-1
asvs_ref: v5.0.0-16.3.1
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.3.1] Verify that all authentication operations are logged, including successful and unsuccessful attempts. Additional metadata, such as the type of authentication or factors used, should also be collected.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

### v5.0.0-16.3.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that failed authorization attempts are logged. For L3, this must include logging all authorization decisions, including logging when sensitive data is accessed (without logging the sensitive data itself).

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.3.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-3-2
asvs_ref: v5.0.0-16.3.2
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.3.2] Verify that failed authorization attempts are logged. For L3, this must include logging all authorization decisions, including logging when sensitive data is accessed (without logging the sensitive data itself).
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

### v5.0.0-16.3.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application logs the security events that are defined in the documentation and also logs attempts to bypass the security controls, such as input validation, business logic, and anti-automation.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.3.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-3-3
asvs_ref: v5.0.0-16.3.3
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.3.3] Verify that the application logs the security events that are defined in the documentation and also logs attempts to bypass the security controls, such as input validation, business logic, and anti-automation.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

### v5.0.0-16.3.4  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application logs unexpected errors and security control failures such as backend TLS failures.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.3.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-3-4
asvs_ref: v5.0.0-16.3.4
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.3.4] Verify that the application logs unexpected errors and security control failures such as backend TLS failures.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

## V16.4 Log Protection

**官方章节链接**: [V16.4 Log Protection](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md#v164-log-protection)

### v5.0.0-16.4.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that all logging components appropriately encode data to prevent log injection.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.4.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-4-1
asvs_ref: v5.0.0-16.4.1
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.4.1] Verify that all logging components appropriately encode data to prevent log injection.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

### v5.0.0-16.4.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that logs are protected from unauthorized access and cannot be modified.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.4.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-4-2
asvs_ref: v5.0.0-16.4.2
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.4.2] Verify that logs are protected from unauthorized access and cannot be modified.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

### v5.0.0-16.4.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that logs are securely transmitted to a logically separate system for analysis, detection, alerting, and escalation. The aim is to ensure that if the application is breached, the logs are not compromised.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.4.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-4-3
asvs_ref: v5.0.0-16.4.3
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.4.3] Verify that logs are securely transmitted to a logically separate system for analysis, detection, alerting, and escalation. The aim is to ensure that if the application is breached, the logs are not compromised.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

## V16.5 Error Handling

**官方章节链接**: [V16.5 Error Handling](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md#v165-error-handling)

### v5.0.0-16.5.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that a generic message is returned to the consumer when an unexpected or security-sensitive error occurs, ensuring no exposure of sensitive internal system data such as stack traces, queries, secret keys, and tokens.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.5.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-5-1
asvs_ref: v5.0.0-16.5.1
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.5.1] Verify that a generic message is returned to the consumer when an unexpected or security-sensitive error occurs, ensuring no exposure of sensitive internal system data such as stack traces, queries, secret keys, and tokens.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

### v5.0.0-16.5.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application continues to operate securely when external resource access fails, for example, by using patterns such as circuit breakers or graceful degradation.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.5.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-5-2
asvs_ref: v5.0.0-16.5.2
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.5.2] Verify that the application continues to operate securely when external resource access fails, for example, by using patterns such as circuit breakers or graceful degradation.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

### v5.0.0-16.5.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application fails gracefully and securely, including when an exception occurs, preventing fail-open conditions such as processing a transaction despite errors resulting from validation logic.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.5.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-5-3
asvs_ref: v5.0.0-16.5.3
level: L2
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.5.3] Verify that the application fails gracefully and securely, including when an exception occurs, preventing fail-open conditions such as processing a transaction despite errors resulting from validation logic.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```

### v5.0.0-16.5.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that a "last resort" error handler is defined which will catch all unhandled exceptions. This is both to avoid losing error details that must go to log files and to ensure that an error does not take down the entire application process, leading to a loss of availability.

**出处**: [0x25-V16-Security-Logging-and-Error-Handling.md (v5.0.0-16.5.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V16-16-5-4
asvs_ref: v5.0.0-16.5.4
level: L3
category: V16 Security Logging and Error Handling
intent: |
  [ASVS v5.0.0-16.5.4] Verify that a "last resort" error handler is defined which will catch all unhandled exceptions. This is both to avoid losing error details that must go to log files and to ensure that an error does not take down the entire application process, leading to a loss of availability.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
license: CC BY-SA 4.0
```


---
*本章共 17 条 ASVS 需求，全部来自 [0x25-V16-Security-Logging-and-Error-Handling.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)*