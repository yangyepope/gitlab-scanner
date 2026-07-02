# V8 Authorization — AI 扫描规则库

> **来源**: OWASP Application Security Verification Standard 5.0.0  
> **官方源文件**: [0x17-V8-Authorization.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
> **License**: CC BY-SA 4.0  
> **本章中文类别**: 授权 — RBAC、IDOR/BOLA/BOPLA、多租户、行/列级权限  
> **引用格式**: `v5.0.0-<chapter>.<section>.<requirement>` (官方约定)

## Control Objective (官方原文)

> Authorization ensures that access is granted only to permitted consumers (users, servers, and other clients). To enforce the Principle of Least Privilege (POLP), verified applications must meet the following high-level requirements: * Document authorization rules, including decision-making factors and environmental contexts. * Consumers should have access only to resources permitted by their defined entitlements.

---

## V8.1 Authorization Documentation

**官方章节链接**: [V8.1 Authorization Documentation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md#v81-authorization-documentation)

### v5.0.0-8.1.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that authorization documentation defines rules for restricting function-level and data-specific access based on consumer permissions and resource attributes.

**出处**: [0x17-V8-Authorization.md (v5.0.0-8.1.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V8-8-1-1
asvs_ref: v5.0.0-8.1.1
level: L1
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.1.1] Verify that authorization documentation defines rules for restricting function-level and data-specific access based on consumer permissions and resource attributes.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```

### v5.0.0-8.1.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that authorization documentation defines rules for field-level access restrictions (both read and write) based on consumer permissions and resource attributes. Note that these rules might depend on other attribute values of the relevant data object, such as state or status.

**出处**: [0x17-V8-Authorization.md (v5.0.0-8.1.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V8-8-1-2
asvs_ref: v5.0.0-8.1.2
level: L2
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.1.2] Verify that authorization documentation defines rules for field-level access restrictions (both read and write) based on consumer permissions and resource attributes. Note that these rules might depend on other attribute values of the relevant data object, such as state or status.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```

### v5.0.0-8.1.3  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the application's documentation defines the environmental and contextual attributes (including but not limited to, time of day, user location, IP address, or device) that are used in the application to make security decisions, including those pertaining to authentication and authorization.

**出处**: [0x17-V8-Authorization.md (v5.0.0-8.1.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V8-8-1-3
asvs_ref: v5.0.0-8.1.3
level: L3
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.1.3] Verify that the application's documentation defines the environmental and contextual attributes (including but not limited to, time of day, user location, IP address, or device) that are used in the application to make security decisions, including those pertaining to authentication and authorization.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```

### v5.0.0-8.1.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that authentication and authorization documentation defines how environmental and contextual factors are used in decision-making, in addition to function-level, data-specific, and field-level authorization. This should include the attributes evaluated, thresholds for risk, and actions taken (e.g., allow, challenge, deny, step-up authentication).

**出处**: [0x17-V8-Authorization.md (v5.0.0-8.1.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V8-8-1-4
asvs_ref: v5.0.0-8.1.4
level: L3
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.1.4] Verify that authentication and authorization documentation defines how environmental and contextual factors are used in decision-making, in addition to function-level, data-specific, and field-level authorization. This should include the attributes evaluated, thresholds for risk, and actions taken (e.g., allow, challenge, deny, step-up authentication).
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```

## V8.2 General Authorization Design

**官方章节链接**: [V8.2 General Authorization Design](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md#v82-general-authorization-design)

### v5.0.0-8.2.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application ensures that function-level access is restricted to consumers with explicit permissions.

**出处**: [0x17-V8-Authorization.md (v5.0.0-8.2.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V8-8-2-1
asvs_ref: v5.0.0-8.2.1
level: L1
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.2.1] Verify that the application ensures that function-level access is restricted to consumers with explicit permissions.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```

### v5.0.0-8.2.2  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application ensures that data-specific access is restricted to consumers with explicit permissions to specific data items to mitigate insecure direct object reference (IDOR) and broken object level authorization (BOLA).

**出处**: [0x17-V8-Authorization.md (v5.0.0-8.2.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V8-8-2-2
asvs_ref: v5.0.0-8.2.2
level: L1
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.2.2] Verify that the application ensures that data-specific access is restricted to consumers with explicit permissions to specific data items to mitigate insecure direct object reference (IDOR) and broken object level authorization (BOLA).
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```

### v5.0.0-8.2.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application ensures that field-level access is restricted to consumers with explicit permissions to specific fields to mitigate broken object property level authorization (BOPLA).

**出处**: [0x17-V8-Authorization.md (v5.0.0-8.2.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V8-8-2-3
asvs_ref: v5.0.0-8.2.3
level: L2
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.2.3] Verify that the application ensures that field-level access is restricted to consumers with explicit permissions to specific fields to mitigate broken object property level authorization (BOPLA).
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```

### v5.0.0-8.2.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that adaptive security controls based on a consumer's environmental and contextual attributes (such as time of day, location, IP address, or device) are implemented for authentication and authorization decisions, as defined in the application's documentation. These controls must be applied when the consumer tries to start a new session and also during an existing session.

**出处**: [0x17-V8-Authorization.md (v5.0.0-8.2.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V8-8-2-4
asvs_ref: v5.0.0-8.2.4
level: L3
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.2.4] Verify that adaptive security controls based on a consumer's environmental and contextual attributes (such as time of day, location, IP address, or device) are implemented for authentication and authorization decisions, as defined in the application's documentation. These controls must be applied when the consumer tries to start a new session and also during an existing session.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```

## V8.3 Operation Level Authorization

**官方章节链接**: [V8.3 Operation Level Authorization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md#v83-operation-level-authorization)

### v5.0.0-8.3.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application enforces authorization rules at a trusted service layer and doesn't rely on controls that an untrusted consumer could manipulate, such as client-side JavaScript.

**出处**: [0x17-V8-Authorization.md (v5.0.0-8.3.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V8-8-3-1
asvs_ref: v5.0.0-8.3.1
level: L1
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.3.1] Verify that the application enforces authorization rules at a trusted service layer and doesn't rely on controls that an untrusted consumer could manipulate, such as client-side JavaScript.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```

### v5.0.0-8.3.2  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that changes to values on which authorization decisions are made are applied immediately. Where changes cannot be applied immediately, (such as when relying on data in self-contained tokens), there must be mitigating controls to alert when a consumer performs an action when they are no longer authorized to do so and revert the change. Note that this alternative would not mitigate information leakage.

**出处**: [0x17-V8-Authorization.md (v5.0.0-8.3.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V8-8-3-2
asvs_ref: v5.0.0-8.3.2
level: L3
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.3.2] Verify that changes to values on which authorization decisions are made are applied immediately. Where changes cannot be applied immediately, (such as when relying on data in self-contained tokens), there must be mitigating controls to alert when a consumer performs an action when they are no longer authorized to do so and revert the change. Note that this alternative would not mitigate information leakage.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```

### v5.0.0-8.3.3  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that access to an object is based on the originating subject's (e.g. consumer's) permissions, not on the permissions of any intermediary or service acting on their behalf. For example, if a consumer calls a web service using a self-contained token for authentication, and the service then requests data from a different service, the second service will use the consumer's token, rather than a machine-to-machine token from the first service, to make permission decisions.

**出处**: [0x17-V8-Authorization.md (v5.0.0-8.3.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V8-8-3-3
asvs_ref: v5.0.0-8.3.3
level: L3
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.3.3] Verify that access to an object is based on the originating subject's (e.g. consumer's) permissions, not on the permissions of any intermediary or service acting on their behalf. For example, if a consumer calls a web service using a self-contained token for authentication, and the service then requests data from a different service, the second service will use the consumer's token, rather than a machine-to-machine token from the first service, to make permission decisions.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```

## V8.4 Other Authorization Considerations

**官方章节链接**: [V8.4 Other Authorization Considerations](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md#v84-other-authorization-considerations)

### v5.0.0-8.4.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that multi-tenant applications use cross-tenant controls to ensure consumer operations will never affect tenants with which they do not have permissions to interact.

**出处**: [0x17-V8-Authorization.md (v5.0.0-8.4.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V8-8-4-1
asvs_ref: v5.0.0-8.4.1
level: L2
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.4.1] Verify that multi-tenant applications use cross-tenant controls to ensure consumer operations will never affect tenants with which they do not have permissions to interact.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```

### v5.0.0-8.4.2  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that access to administrative interfaces incorporates multiple layers of security, including continuous consumer identity verification, device security posture assessment, and contextual risk analysis, ensuring that network location or trusted endpoints are not the sole factors for authorization even though they may reduce the likelihood of unauthorized access.

**出处**: [0x17-V8-Authorization.md (v5.0.0-8.4.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V8-8-4-2
asvs_ref: v5.0.0-8.4.2
level: L3
category: V8 Authorization
intent: |
  [ASVS v5.0.0-8.4.2] Verify that access to administrative interfaces incorporates multiple layers of security, including continuous consumer identity verification, device security posture assessment, and contextual risk analysis, ensuring that network location or trusted endpoints are not the sole factors for authorization even though they may reduce the likelihood of unauthorized access.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
license: CC BY-SA 4.0
```


---
*本章共 13 条 ASVS 需求，全部来自 [0x17-V8-Authorization.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)*