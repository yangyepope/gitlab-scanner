# V7 Session Management — AI 扫描规则库

> **来源**: OWASP Application Security Verification Standard 5.0.0  
> **官方源文件**: [0x16-V7-Session-Management.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
> **License**: CC BY-SA 4.0  
> **本章中文类别**: 会话管理 — Cookie、超时、终止、并发会话  
> **引用格式**: `v5.0.0-<chapter>.<section>.<requirement>` (官方约定)

## Control Objective (官方原文)

> Session management mechanisms allow applications to correlate user and device interactions over time, even when using stateless communication protocols (such as HTTP). Modern applications may use multiple session tokens with distinct characteristics and purposes. A secure session management system is one that prevents attackers from obtaining, utilizing, or otherwise abusing a victim's session. Applications maintaining sessions must ensure that the following high-level session management requirements are met: * Sessions are unique to each individual and cannot be guessed or shared. * Sessions are invalidated when no longer required and are timed out during periods of inactivity. Many of the requirements in this chapter relate to selected [NIST SP 800-63 Digital Identity Guidelines](https://pages.nist.gov/800-63-4/) controls, focusing on common threats and commonly exploited authentication weaknesses. Note that requirements for specific implementation details of certain session management mechanisms can be found elsewhere: * HTTP Cookies are a common mechanism for securing session tokens. Specific security requirements for cookies can be found in the "Web Frontend Security" chapter. * Self-contained tokens are frequently used as a way of maintaining sessions. Specific security requirements can be found in the "Self-contained Tokens" chapter.

---

## V7.1 Session Management Documentation

**官方章节链接**: [V7.1 Session Management Documentation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md#v71-session-management-documentation)

### v5.0.0-7.1.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the user's session inactivity timeout and absolute maximum session lifetime are documented, are appropriate in combination with other controls, and that the documentation includes justification for any deviations from NIST SP 800-63B re-authentication requirements.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.1.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-1-1
asvs_ref: v5.0.0-7.1.1
level: L2
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.1.1] Verify that the user's session inactivity timeout and absolute maximum session lifetime are documented, are appropriate in combination with other controls, and that the documentation includes justification for any deviations from NIST SP 800-63B re-authentication requirements.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

### v5.0.0-7.1.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the documentation defines how many concurrent (parallel) sessions are allowed for one account as well as the intended behaviors and actions to be taken when the maximum number of active sessions is reached.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.1.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-1-2
asvs_ref: v5.0.0-7.1.2
level: L2
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.1.2] Verify that the documentation defines how many concurrent (parallel) sessions are allowed for one account as well as the intended behaviors and actions to be taken when the maximum number of active sessions is reached.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

### v5.0.0-7.1.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that all systems that create and manage user sessions as part of a federated identity management ecosystem (such as SSO systems) are documented along with controls to coordinate session lifetimes, termination, and any other conditions that require re-authentication.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.1.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-1-3
asvs_ref: v5.0.0-7.1.3
level: L2
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.1.3] Verify that all systems that create and manage user sessions as part of a federated identity management ecosystem (such as SSO systems) are documented along with controls to coordinate session lifetimes, termination, and any other conditions that require re-authentication.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

## V7.2 Fundamental Session Management Security

**官方章节链接**: [V7.2 Fundamental Session Management Security](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md#v72-fundamental-session-management-security)

### v5.0.0-7.2.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application performs all session token verification using a trusted, backend service.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.2.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-2-1
asvs_ref: v5.0.0-7.2.1
level: L1
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.2.1] Verify that the application performs all session token verification using a trusted, backend service.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

### v5.0.0-7.2.2  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application uses either self-contained or reference tokens that are dynamically generated for session management, i.e. not using static API secrets and keys.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.2.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-2-2
asvs_ref: v5.0.0-7.2.2
level: L1
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.2.2] Verify that the application uses either self-contained or reference tokens that are dynamically generated for session management, i.e. not using static API secrets and keys.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

### v5.0.0-7.2.3  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that if reference tokens are used to represent user sessions, they are unique and generated using a cryptographically secure pseudo-random number generator (CSPRNG) and possess at least 128 bits of entropy.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.2.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-2-3
asvs_ref: v5.0.0-7.2.3
level: L1
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.2.3] Verify that if reference tokens are used to represent user sessions, they are unique and generated using a cryptographically secure pseudo-random number generator (CSPRNG) and possess at least 128 bits of entropy.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

### v5.0.0-7.2.4  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application generates a new session token on user authentication, including re-authentication, and terminates the current session token.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.2.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-2-4
asvs_ref: v5.0.0-7.2.4
level: L1
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.2.4] Verify that the application generates a new session token on user authentication, including re-authentication, and terminates the current session token.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

## V7.3 Session Timeout

**官方章节链接**: [V7.3 Session Timeout](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md#v73-session-timeout)

### v5.0.0-7.3.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that there is an inactivity timeout such that re-authentication is enforced according to risk analysis and documented security decisions.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.3.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-3-1
asvs_ref: v5.0.0-7.3.1
level: L2
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.3.1] Verify that there is an inactivity timeout such that re-authentication is enforced according to risk analysis and documented security decisions.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

### v5.0.0-7.3.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that there is an absolute maximum session lifetime such that re-authentication is enforced according to risk analysis and documented security decisions.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.3.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-3-2
asvs_ref: v5.0.0-7.3.2
level: L2
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.3.2] Verify that there is an absolute maximum session lifetime such that re-authentication is enforced according to risk analysis and documented security decisions.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

## V7.4 Session Termination

**官方章节链接**: [V7.4 Session Termination](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md#v74-session-termination)

### v5.0.0-7.4.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that when session termination is triggered (such as logout or expiration), the application disallows any further use of the session. For reference tokens or stateful sessions, this means invalidating the session data at the application backend. Applications using self-contained tokens will need a solution such as maintaining a list of terminated tokens, disallowing tokens produced before a per-user date and time or rotating a per-user signing key.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.4.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-4-1
asvs_ref: v5.0.0-7.4.1
level: L1
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.4.1] Verify that when session termination is triggered (such as logout or expiration), the application disallows any further use of the session. For reference tokens or stateful sessions, this means invalidating the session data at the application backend. Applications using self-contained tokens will need a solution such as maintaining a list of terminated tokens, disallowing tokens produced before a per-user date and time or rotating a per-user signing key.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

### v5.0.0-7.4.2  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application terminates all active sessions when a user account is disabled or deleted (such as an employee leaving the company).

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.4.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-4-2
asvs_ref: v5.0.0-7.4.2
level: L1
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.4.2] Verify that the application terminates all active sessions when a user account is disabled or deleted (such as an employee leaving the company).
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

### v5.0.0-7.4.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application gives the option to terminate all other active sessions after a successful change or removal of any authentication factor (including password change via reset or recovery and, if present, an MFA settings update).

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.4.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-4-3
asvs_ref: v5.0.0-7.4.3
level: L2
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.4.3] Verify that the application gives the option to terminate all other active sessions after a successful change or removal of any authentication factor (including password change via reset or recovery and, if present, an MFA settings update).
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

### v5.0.0-7.4.4  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that all pages that require authentication have easy and visible access to logout functionality.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.4.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-4-4
asvs_ref: v5.0.0-7.4.4
level: L2
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.4.4] Verify that all pages that require authentication have easy and visible access to logout functionality.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

### v5.0.0-7.4.5  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that application administrators are able to terminate active sessions for an individual user or for all users.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.4.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-4-5
asvs_ref: v5.0.0-7.4.5
level: L2
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.4.5] Verify that application administrators are able to terminate active sessions for an individual user or for all users.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

## V7.5 Defenses Against Session Abuse

**官方章节链接**: [V7.5 Defenses Against Session Abuse](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md#v75-defenses-against-session-abuse)

### v5.0.0-7.5.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application requires full re-authentication before allowing modifications to sensitive account attributes which may affect authentication such as email address, phone number, MFA configuration, or other information used in account recovery.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.5.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-5-1
asvs_ref: v5.0.0-7.5.1
level: L2
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.5.1] Verify that the application requires full re-authentication before allowing modifications to sensitive account attributes which may affect authentication such as email address, phone number, MFA configuration, or other information used in account recovery.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

### v5.0.0-7.5.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that users are able to view and (having authenticated again with at least one factor) terminate any or all currently active sessions.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.5.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-5-2
asvs_ref: v5.0.0-7.5.2
level: L2
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.5.2] Verify that users are able to view and (having authenticated again with at least one factor) terminate any or all currently active sessions.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

### v5.0.0-7.5.3  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the application requires further authentication with at least one factor or secondary verification before performing highly sensitive transactions or operations.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.5.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-5-3
asvs_ref: v5.0.0-7.5.3
level: L3
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.5.3] Verify that the application requires further authentication with at least one factor or secondary verification before performing highly sensitive transactions or operations.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

## V7.6 Federated Re-authentication

**官方章节链接**: [V7.6 Federated Re-authentication](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md#v76-federated-re-authentication)

### v5.0.0-7.6.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that session lifetime and termination between Relying Parties (RPs) and Identity Providers (IdPs) behave as documented, requiring re-authentication as necessary such as when the maximum time between IdP authentication events is reached.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.6.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-6-1
asvs_ref: v5.0.0-7.6.1
level: L2
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.6.1] Verify that session lifetime and termination between Relying Parties (RPs) and Identity Providers (IdPs) behave as documented, requiring re-authentication as necessary such as when the maximum time between IdP authentication events is reached.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```

### v5.0.0-7.6.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that creation of a session requires either the user's consent or an explicit action, preventing the creation of new application sessions without user interaction.

**出处**: [0x16-V7-Session-Management.md (v5.0.0-7.6.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V7-7-6-2
asvs_ref: v5.0.0-7.6.2
level: L2
category: V7 Session Management
intent: |
  [ASVS v5.0.0-7.6.2] Verify that creation of a session requires either the user's consent or an explicit action, preventing the creation of new application sessions without user interaction.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
license: CC BY-SA 4.0
```


---
*本章共 19 条 ASVS 需求，全部来自 [0x16-V7-Session-Management.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)*