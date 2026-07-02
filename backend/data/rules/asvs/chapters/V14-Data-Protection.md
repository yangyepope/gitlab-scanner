# V14 Data Protection — AI 扫描规则库

> **来源**: OWASP Application Security Verification Standard 5.0.0  
> **官方源文件**: [0x23-V14-Data-Protection.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
> **License**: CC BY-SA 4.0  
> **本章中文类别**: 数据保护 — 脱敏、内存清理、备份、临时文件  
> **引用格式**: `v5.0.0-<chapter>.<section>.<requirement>` (官方约定)

## Control Objective (官方原文)

> Applications cannot account for all usage patterns and user behaviors, and should therefore implement controls to limit unauthorized access to sensitive data on client devices. This chapter includes requirements related to defining what data needs to be protected, how it should be protected, and specific mechanisms to implement or pitfalls to avoid. Another consideration for data protection is bulk extraction, modification, or excessive usage. Each system's requirements are likely to be very different, so determining what is "abnormal" must consider the threat model and business risk. From an ASVS perspective, detecting these issues is handled in the "Security Logging and Error Handling" chapter, and setting limits is handled in the "Validation and Business Logic" chapter.

---

## V14.1 Data Protection Documentation

**官方章节链接**: [V14.1 Data Protection Documentation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md#v141-data-protection-documentation)

### v5.0.0-14.1.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that all sensitive data created and processed by the application has been identified and classified into protection levels. This includes data that is only encoded and therefore easily decoded, such as Base64 strings or the plaintext payload inside a JWT. Protection levels need to take into account any data protection and privacy regulations and standards which the application is required to comply with.

**出处**: [0x23-V14-Data-Protection.md (v5.0.0-14.1.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V14-14-1-1
asvs_ref: v5.0.0-14.1.1
level: L2
category: V14 Data Protection
intent: |
  [ASVS v5.0.0-14.1.1] Verify that all sensitive data created and processed by the application has been identified and classified into protection levels. This includes data that is only encoded and therefore easily decoded, such as Base64 strings or the plaintext payload inside a JWT. Protection levels need to take into account any data protection and privacy regulations and standards which the application is required to comply with.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
license: CC BY-SA 4.0
```

### v5.0.0-14.1.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that all sensitive data protection levels have a documented set of protection requirements. This must include (but not be limited to) requirements related to general encryption, integrity verification, retention, how the data is to be logged, access controls around sensitive data in logs, database-level encryption, privacy and privacy-enhancing technologies to be used, and other confidentiality requirements.

**出处**: [0x23-V14-Data-Protection.md (v5.0.0-14.1.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V14-14-1-2
asvs_ref: v5.0.0-14.1.2
level: L2
category: V14 Data Protection
intent: |
  [ASVS v5.0.0-14.1.2] Verify that all sensitive data protection levels have a documented set of protection requirements. This must include (but not be limited to) requirements related to general encryption, integrity verification, retention, how the data is to be logged, access controls around sensitive data in logs, database-level encryption, privacy and privacy-enhancing technologies to be used, and other confidentiality requirements.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
license: CC BY-SA 4.0
```

## V14.2 General Data Protection

**官方章节链接**: [V14.2 General Data Protection](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md#v142-general-data-protection)

### v5.0.0-14.2.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that sensitive data is only sent to the server in the HTTP message body or header fields, and that the URL and query string do not contain sensitive information, such as an API key or session token.

**出处**: [0x23-V14-Data-Protection.md (v5.0.0-14.2.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V14-14-2-1
asvs_ref: v5.0.0-14.2.1
level: L1
category: V14 Data Protection
intent: |
  [ASVS v5.0.0-14.2.1] Verify that sensitive data is only sent to the server in the HTTP message body or header fields, and that the URL and query string do not contain sensitive information, such as an API key or session token.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
license: CC BY-SA 4.0
```

### v5.0.0-14.2.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application prevents sensitive data from being cached in server components, such as load balancers and application caches, or ensures that the data is securely purged after use.

**出处**: [0x23-V14-Data-Protection.md (v5.0.0-14.2.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V14-14-2-2
asvs_ref: v5.0.0-14.2.2
level: L2
category: V14 Data Protection
intent: |
  [ASVS v5.0.0-14.2.2] Verify that the application prevents sensitive data from being cached in server components, such as load balancers and application caches, or ensures that the data is securely purged after use.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
license: CC BY-SA 4.0
```

### v5.0.0-14.2.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that defined sensitive data is not sent to untrusted parties (e.g., user trackers) to prevent unwanted collection of data outside of the application's control.

**出处**: [0x23-V14-Data-Protection.md (v5.0.0-14.2.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V14-14-2-3
asvs_ref: v5.0.0-14.2.3
level: L2
category: V14 Data Protection
intent: |
  [ASVS v5.0.0-14.2.3] Verify that defined sensitive data is not sent to untrusted parties (e.g., user trackers) to prevent unwanted collection of data outside of the application's control.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
license: CC BY-SA 4.0
```

### v5.0.0-14.2.4  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that controls around sensitive data related to encryption, integrity verification, retention, how the data is to be logged, access controls around sensitive data in logs, privacy and privacy-enhancing technologies, are implemented as defined in the documentation for the specific data's protection level.

**出处**: [0x23-V14-Data-Protection.md (v5.0.0-14.2.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V14-14-2-4
asvs_ref: v5.0.0-14.2.4
level: L2
category: V14 Data Protection
intent: |
  [ASVS v5.0.0-14.2.4] Verify that controls around sensitive data related to encryption, integrity verification, retention, how the data is to be logged, access controls around sensitive data in logs, privacy and privacy-enhancing technologies, are implemented as defined in the documentation for the specific data's protection level.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
license: CC BY-SA 4.0
```

### v5.0.0-14.2.5  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that caching mechanisms are configured to only cache responses which have the expected content type for that resource and do not contain sensitive, dynamic content. The web server should return a 404 or 302 response when a non-existent file is accessed rather than returning a different, valid file. This should prevent Web Cache Deception attacks.

**出处**: [0x23-V14-Data-Protection.md (v5.0.0-14.2.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V14-14-2-5
asvs_ref: v5.0.0-14.2.5
level: L3
category: V14 Data Protection
intent: |
  [ASVS v5.0.0-14.2.5] Verify that caching mechanisms are configured to only cache responses which have the expected content type for that resource and do not contain sensitive, dynamic content. The web server should return a 404 or 302 response when a non-existent file is accessed rather than returning a different, valid file. This should prevent Web Cache Deception attacks.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
license: CC BY-SA 4.0
```

### v5.0.0-14.2.6  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the application only returns the minimum required sensitive data for the application's functionality. For example, only returning some of the digits of a credit card number and not the full number. If the complete data is required, it should be masked in the user interface unless the user specifically views it.

**出处**: [0x23-V14-Data-Protection.md (v5.0.0-14.2.6)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V14-14-2-6
asvs_ref: v5.0.0-14.2.6
level: L3
category: V14 Data Protection
intent: |
  [ASVS v5.0.0-14.2.6] Verify that the application only returns the minimum required sensitive data for the application's functionality. For example, only returning some of the digits of a credit card number and not the full number. If the complete data is required, it should be masked in the user interface unless the user specifically views it.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
license: CC BY-SA 4.0
```

### v5.0.0-14.2.7  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that sensitive information is subject to data retention classification, ensuring that outdated or unnecessary data is deleted automatically, on a defined schedule, or as the situation requires.

**出处**: [0x23-V14-Data-Protection.md (v5.0.0-14.2.7)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V14-14-2-7
asvs_ref: v5.0.0-14.2.7
level: L3
category: V14 Data Protection
intent: |
  [ASVS v5.0.0-14.2.7] Verify that sensitive information is subject to data retention classification, ensuring that outdated or unnecessary data is deleted automatically, on a defined schedule, or as the situation requires.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
license: CC BY-SA 4.0
```

### v5.0.0-14.2.8  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that sensitive information is removed from the metadata of user-submitted files unless storage is consented to by the user.

**出处**: [0x23-V14-Data-Protection.md (v5.0.0-14.2.8)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V14-14-2-8
asvs_ref: v5.0.0-14.2.8
level: L3
category: V14 Data Protection
intent: |
  [ASVS v5.0.0-14.2.8] Verify that sensitive information is removed from the metadata of user-submitted files unless storage is consented to by the user.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
license: CC BY-SA 4.0
```

## V14.3 Client-side Data Protection

**官方章节链接**: [V14.3 Client-side Data Protection](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md#v143-client-side-data-protection)

### v5.0.0-14.3.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that authenticated data is cleared from client storage, such as the browser DOM, after the client or session is terminated. The 'Clear-Site-Data' HTTP response header field may be able to help with this but the client-side should also be able to clear up if the server connection is not available when the session is terminated.

**出处**: [0x23-V14-Data-Protection.md (v5.0.0-14.3.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V14-14-3-1
asvs_ref: v5.0.0-14.3.1
level: L1
category: V14 Data Protection
intent: |
  [ASVS v5.0.0-14.3.1] Verify that authenticated data is cleared from client storage, such as the browser DOM, after the client or session is terminated. The 'Clear-Site-Data' HTTP response header field may be able to help with this but the client-side should also be able to clear up if the server connection is not available when the session is terminated.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
license: CC BY-SA 4.0
```

### v5.0.0-14.3.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application sets sufficient anti-caching HTTP response header fields (i.e., Cache-Control: no-store) so that sensitive data is not cached in browsers.

**出处**: [0x23-V14-Data-Protection.md (v5.0.0-14.3.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V14-14-3-2
asvs_ref: v5.0.0-14.3.2
level: L2
category: V14 Data Protection
intent: |
  [ASVS v5.0.0-14.3.2] Verify that the application sets sufficient anti-caching HTTP response header fields (i.e., Cache-Control: no-store) so that sensitive data is not cached in browsers.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
license: CC BY-SA 4.0
```

### v5.0.0-14.3.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that data stored in browser storage (such as localStorage, sessionStorage, IndexedDB, or cookies) does not contain sensitive data, with the exception of session tokens.

**出处**: [0x23-V14-Data-Protection.md (v5.0.0-14.3.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V14-14-3-3
asvs_ref: v5.0.0-14.3.3
level: L2
category: V14 Data Protection
intent: |
  [ASVS v5.0.0-14.3.3] Verify that data stored in browser storage (such as localStorage, sessionStorage, IndexedDB, or cookies) does not contain sensitive data, with the exception of session tokens.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md
license: CC BY-SA 4.0
```


---
*本章共 13 条 ASVS 需求，全部来自 [0x23-V14-Data-Protection.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x23-V14-Data-Protection.md)*