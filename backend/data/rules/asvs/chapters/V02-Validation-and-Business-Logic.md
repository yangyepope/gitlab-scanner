# V2 Validation and Business Logic — AI 扫描规则库

> **来源**: OWASP Application Security Verification Standard 5.0.0  
> **官方源文件**: [0x11-V2-Validation-and-Business-Logic.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
> **License**: CC BY-SA 4.0  
> **本章中文类别**: 输入校验与业务逻辑 — 服务端校验、业务状态机、限流、防自动化  
> **引用格式**: `v5.0.0-<chapter>.<section>.<requirement>` (官方约定)

## Control Objective (官方原文)

> This chapter aims to ensure that a verified application meets the following high-level goals: * Input received by the application matches business or functional expectations. * The business logic flow is sequential, processed in order, and cannot be bypassed. * Business logic includes limits and controls to detect and prevent automated attacks, such as continuous small funds transfers or adding a million friends one at a time. * High-value business logic flows have considered abuse cases and malicious actors, and have protections against spoofing, tampering, information disclosure, and elevation of privilege attacks.

---

## V2.1 Validation and Business Logic Documentation

**官方章节链接**: [V2.1 Validation and Business Logic Documentation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md#v21-validation-and-business-logic-documentation)

### v5.0.0-2.1.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application's documentation defines input validation rules for how to check the validity of data items against an expected structure. This could be common data formats such as credit card numbers, email addresses, telephone numbers, or it could be an internal data format.

**出处**: [0x11-V2-Validation-and-Business-Logic.md (v5.0.0-2.1.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V2-2-1-1
asvs_ref: v5.0.0-2.1.1
level: L1
category: V2 Validation and Business Logic
intent: |
  [ASVS v5.0.0-2.1.1] Verify that the application's documentation defines input validation rules for how to check the validity of data items against an expected structure. This could be common data formats such as credit card numbers, email addresses, telephone numbers, or it could be an internal data format.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
license: CC BY-SA 4.0
```

### v5.0.0-2.1.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application's documentation defines how to validate the logical and contextual consistency of combined data items, such as checking that suburb and ZIP code match.

**出处**: [0x11-V2-Validation-and-Business-Logic.md (v5.0.0-2.1.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V2-2-1-2
asvs_ref: v5.0.0-2.1.2
level: L2
category: V2 Validation and Business Logic
intent: |
  [ASVS v5.0.0-2.1.2] Verify that the application's documentation defines how to validate the logical and contextual consistency of combined data items, such as checking that suburb and ZIP code match.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
license: CC BY-SA 4.0
```

### v5.0.0-2.1.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that expectations for business logic limits and validations are documented, including both per-user and globally across the application.

**出处**: [0x11-V2-Validation-and-Business-Logic.md (v5.0.0-2.1.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V2-2-1-3
asvs_ref: v5.0.0-2.1.3
level: L2
category: V2 Validation and Business Logic
intent: |
  [ASVS v5.0.0-2.1.3] Verify that expectations for business logic limits and validations are documented, including both per-user and globally across the application.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
license: CC BY-SA 4.0
```

## V2.2 Input Validation

**官方章节链接**: [V2.2 Input Validation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md#v22-input-validation)

### v5.0.0-2.2.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that input is validated to enforce business or functional expectations for that input. This should either use positive validation against an allow list of values, patterns, and ranges, or be based on comparing the input to an expected structure and logical limits according to predefined rules. For L1, this can focus on input which is used to make specific business or security decisions. For L2 and up, this should apply to all input.

**出处**: [0x11-V2-Validation-and-Business-Logic.md (v5.0.0-2.2.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V2-2-2-1
asvs_ref: v5.0.0-2.2.1
level: L1
category: V2 Validation and Business Logic
intent: |
  [ASVS v5.0.0-2.2.1] Verify that input is validated to enforce business or functional expectations for that input. This should either use positive validation against an allow list of values, patterns, and ranges, or be based on comparing the input to an expected structure and logical limits according to predefined rules. For L1, this can focus on input which is used to make specific business or security decisions. For L2 and up, this should apply to all input.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
license: CC BY-SA 4.0
```

### v5.0.0-2.2.2  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application is designed to enforce input validation at a trusted service layer. While client-side validation improves usability and should be encouraged, it must not be relied upon as a security control.

**出处**: [0x11-V2-Validation-and-Business-Logic.md (v5.0.0-2.2.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V2-2-2-2
asvs_ref: v5.0.0-2.2.2
level: L1
category: V2 Validation and Business Logic
intent: |
  [ASVS v5.0.0-2.2.2] Verify that the application is designed to enforce input validation at a trusted service layer. While client-side validation improves usability and should be encouraged, it must not be relied upon as a security control.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
license: CC BY-SA 4.0
```

### v5.0.0-2.2.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application ensures that combinations of related data items are reasonable according to the pre-defined rules.

**出处**: [0x11-V2-Validation-and-Business-Logic.md (v5.0.0-2.2.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V2-2-2-3
asvs_ref: v5.0.0-2.2.3
level: L2
category: V2 Validation and Business Logic
intent: |
  [ASVS v5.0.0-2.2.3] Verify that the application ensures that combinations of related data items are reasonable according to the pre-defined rules.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
license: CC BY-SA 4.0
```

## V2.3 Business Logic Security

**官方章节链接**: [V2.3 Business Logic Security](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md#v23-business-logic-security)

### v5.0.0-2.3.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application will only process business logic flows for the same user in the expected sequential step order and without skipping steps.

**出处**: [0x11-V2-Validation-and-Business-Logic.md (v5.0.0-2.3.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V2-2-3-1
asvs_ref: v5.0.0-2.3.1
level: L1
category: V2 Validation and Business Logic
intent: |
  [ASVS v5.0.0-2.3.1] Verify that the application will only process business logic flows for the same user in the expected sequential step order and without skipping steps.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
license: CC BY-SA 4.0
```

### v5.0.0-2.3.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that business logic limits are implemented per the application's documentation to avoid business logic flaws being exploited.

**出处**: [0x11-V2-Validation-and-Business-Logic.md (v5.0.0-2.3.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V2-2-3-2
asvs_ref: v5.0.0-2.3.2
level: L2
category: V2 Validation and Business Logic
intent: |
  [ASVS v5.0.0-2.3.2] Verify that business logic limits are implemented per the application's documentation to avoid business logic flaws being exploited.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
license: CC BY-SA 4.0
```

### v5.0.0-2.3.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that transactions are being used at the business logic level such that either a business logic operation succeeds in its entirety or it is rolled back to the previous correct state.

**出处**: [0x11-V2-Validation-and-Business-Logic.md (v5.0.0-2.3.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V2-2-3-3
asvs_ref: v5.0.0-2.3.3
level: L2
category: V2 Validation and Business Logic
intent: |
  [ASVS v5.0.0-2.3.3] Verify that transactions are being used at the business logic level such that either a business logic operation succeeds in its entirety or it is rolled back to the previous correct state.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
license: CC BY-SA 4.0
```

### v5.0.0-2.3.4  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that business logic level locking mechanisms are used to ensure that limited quantity resources (such as theater seats or delivery slots) cannot be double-booked by manipulating the application's logic.

**出处**: [0x11-V2-Validation-and-Business-Logic.md (v5.0.0-2.3.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V2-2-3-4
asvs_ref: v5.0.0-2.3.4
level: L2
category: V2 Validation and Business Logic
intent: |
  [ASVS v5.0.0-2.3.4] Verify that business logic level locking mechanisms are used to ensure that limited quantity resources (such as theater seats or delivery slots) cannot be double-booked by manipulating the application's logic.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
license: CC BY-SA 4.0
```

### v5.0.0-2.3.5  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that high-value business logic flows require multi-user approval to prevent unauthorized or accidental actions. This could include but is not limited to large monetary transfers, contract approvals, access to classified information, or safety overrides in manufacturing.

**出处**: [0x11-V2-Validation-and-Business-Logic.md (v5.0.0-2.3.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V2-2-3-5
asvs_ref: v5.0.0-2.3.5
level: L3
category: V2 Validation and Business Logic
intent: |
  [ASVS v5.0.0-2.3.5] Verify that high-value business logic flows require multi-user approval to prevent unauthorized or accidental actions. This could include but is not limited to large monetary transfers, contract approvals, access to classified information, or safety overrides in manufacturing.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
license: CC BY-SA 4.0
```

## V2.4 Anti-automation

**官方章节链接**: [V2.4 Anti-automation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md#v24-anti-automation)

### v5.0.0-2.4.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that anti-automation controls are in place to protect against excessive calls to application functions that could lead to data exfiltration, garbage-data creation, quota exhaustion, rate-limit breaches, denial-of-service, or overuse of costly resources.

**出处**: [0x11-V2-Validation-and-Business-Logic.md (v5.0.0-2.4.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V2-2-4-1
asvs_ref: v5.0.0-2.4.1
level: L2
category: V2 Validation and Business Logic
intent: |
  [ASVS v5.0.0-2.4.1] Verify that anti-automation controls are in place to protect against excessive calls to application functions that could lead to data exfiltration, garbage-data creation, quota exhaustion, rate-limit breaches, denial-of-service, or overuse of costly resources.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
license: CC BY-SA 4.0
```

### v5.0.0-2.4.2  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that business logic flows require realistic human timing, preventing excessively rapid transaction submissions.

**出处**: [0x11-V2-Validation-and-Business-Logic.md (v5.0.0-2.4.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V2-2-4-2
asvs_ref: v5.0.0-2.4.2
level: L3
category: V2 Validation and Business Logic
intent: |
  [ASVS v5.0.0-2.4.2] Verify that business logic flows require realistic human timing, preventing excessively rapid transaction submissions.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
license: CC BY-SA 4.0
```


---
*本章共 13 条 ASVS 需求，全部来自 [0x11-V2-Validation-and-Business-Logic.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)*