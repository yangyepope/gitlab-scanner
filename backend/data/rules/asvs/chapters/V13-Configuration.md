# V13 Configuration — AI 扫描规则库

> **来源**: OWASP Application Security Verification Standard 5.0.0  
> **官方源文件**: [0x22-V13-Configuration.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
> **License**: CC BY-SA 4.0  
> **本章中文类别**: 安全配置 — 依赖、构建、部署、Secrets、容器、CSP  
> **引用格式**: `v5.0.0-<chapter>.<section>.<requirement>` (官方约定)

## Control Objective (官方原文)

> The application's default configuration must be secure for use on the Internet. This chapter provides guidance on the various configurations necessary to achieve this, including those applied during development, build, and deployment. Topics covered include preventing data leakage, securely managing communication between components, and protecting secrets.

---

## V13.1 Configuration Documentation

**官方章节链接**: [V13.1 Configuration Documentation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md#v131-configuration-documentation)

### v5.0.0-13.1.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that all communication needs for the application are documented. This must include external services which the application relies upon and cases where an end user might be able to provide an external location to which the application will then connect.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.1.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-1-1
asvs_ref: v5.0.0-13.1.1
level: L2
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.1.1] Verify that all communication needs for the application are documented. This must include external services which the application relies upon and cases where an end user might be able to provide an external location to which the application will then connect.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.1.2  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that for each service the application uses, the documentation defines the maximum number of concurrent connections (e.g., connection pool limits) and how the application behaves when that limit is reached, including any fallback or recovery mechanisms, to prevent denial of service conditions.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.1.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-1-2
asvs_ref: v5.0.0-13.1.2
level: L3
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.1.2] Verify that for each service the application uses, the documentation defines the maximum number of concurrent connections (e.g., connection pool limits) and how the application behaves when that limit is reached, including any fallback or recovery mechanisms, to prevent denial of service conditions.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.1.3  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the application documentation defines resource‑management strategies for every external system or service it uses (e.g., databases, file handles, threads, HTTP connections). This should include resource‑release procedures, timeout settings, failure handling, and where retry logic is implemented, specifying retry limits, delays, and back‑off algorithms. For synchronous HTTP request–response operations it should mandate short timeouts and either disable retries or strictly limit retries to prevent cascading delays and resource exhaustion.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.1.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-1-3
asvs_ref: v5.0.0-13.1.3
level: L3
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.1.3] Verify that the application documentation defines resource‑management strategies for every external system or service it uses (e.g., databases, file handles, threads, HTTP connections). This should include resource‑release procedures, timeout settings, failure handling, and where retry logic is implemented, specifying retry limits, delays, and back‑off algorithms. For synchronous HTTP request–response operations it should mandate short timeouts and either disable retries or strictly limit retries to prevent cascading delays and resource exhaustion.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.1.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the application's documentation defines the secrets that are critical for the security of the application and a schedule for rotating them, based on the organization's threat model and business requirements.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.1.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-1-4
asvs_ref: v5.0.0-13.1.4
level: L3
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.1.4] Verify that the application's documentation defines the secrets that are critical for the security of the application and a schedule for rotating them, based on the organization's threat model and business requirements.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

## V13.2 Backend Communication Configuration

**官方章节链接**: [V13.2 Backend Communication Configuration](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md#v132-backend-communication-configuration)

### v5.0.0-13.2.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that communications between backend application components that don't support the application's standard user session mechanism, including APIs, middleware, and data layers, are authenticated. Authentication must use individual service accounts, short-term tokens, or certificate-based authentication and not unchanging credentials such as passwords, API keys, or shared accounts with privileged access.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.2.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-2-1
asvs_ref: v5.0.0-13.2.1
level: L2
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.2.1] Verify that communications between backend application components that don't support the application's standard user session mechanism, including APIs, middleware, and data layers, are authenticated. Authentication must use individual service accounts, short-term tokens, or certificate-based authentication and not unchanging credentials such as passwords, API keys, or shared accounts with privileged access.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.2.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that communications between backend application components, including local or operating system services, APIs, middleware, and data layers, are performed with accounts assigned the least necessary privileges.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.2.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-2-2
asvs_ref: v5.0.0-13.2.2
level: L2
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.2.2] Verify that communications between backend application components, including local or operating system services, APIs, middleware, and data layers, are performed with accounts assigned the least necessary privileges.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.2.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that if a credential has to be used for service authentication, the credential being used by the consumer is not a default credential (e.g., root/root or admin/admin).

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.2.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-2-3
asvs_ref: v5.0.0-13.2.3
level: L2
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.2.3] Verify that if a credential has to be used for service authentication, the credential being used by the consumer is not a default credential (e.g., root/root or admin/admin).
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.2.4  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that an allowlist is used to define the external resources or systems with which the application is permitted to communicate (e.g., for outbound requests, data loads, or file access). This allowlist can be implemented at the application layer, web server, firewall, or a combination of different layers.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.2.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-2-4
asvs_ref: v5.0.0-13.2.4
level: L2
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.2.4] Verify that an allowlist is used to define the external resources or systems with which the application is permitted to communicate (e.g., for outbound requests, data loads, or file access). This allowlist can be implemented at the application layer, web server, firewall, or a combination of different layers.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.2.5  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the web or application server is configured with an allowlist of resources or systems to which the server can send requests or load data or files from.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.2.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-2-5
asvs_ref: v5.0.0-13.2.5
level: L2
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.2.5] Verify that the web or application server is configured with an allowlist of resources or systems to which the server can send requests or load data or files from.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.2.6  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that where the application connects to separate services, it follows the documented configuration for each connection, such as maximum parallel connections, behavior when maximum allowed connections is reached, connection timeouts, and retry strategies.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.2.6)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-2-6
asvs_ref: v5.0.0-13.2.6
level: L3
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.2.6] Verify that where the application connects to separate services, it follows the documented configuration for each connection, such as maximum parallel connections, behavior when maximum allowed connections is reached, connection timeouts, and retry strategies.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

## V13.3 Secret Management

**官方章节链接**: [V13.3 Secret Management](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md#v133-secret-management)

### v5.0.0-13.3.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that a secrets management solution, such as a key vault, is used to securely create, store, control access to, and destroy backend secrets. These could include passwords, key material, integrations with databases and third-party systems, keys and seeds for time-based tokens, other internal secrets, and API keys. Secrets must not be included in application source code or included in build artifacts. For an L3 application, this must involve a hardware-backed solution such as an HSM.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.3.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-3-1
asvs_ref: v5.0.0-13.3.1
level: L2
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.3.1] Verify that a secrets management solution, such as a key vault, is used to securely create, store, control access to, and destroy backend secrets. These could include passwords, key material, integrations with databases and third-party systems, keys and seeds for time-based tokens, other internal secrets, and API keys. Secrets must not be included in application source code or included in build artifacts. For an L3 application, this must involve a hardware-backed solution such as an HSM.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.3.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that access to secret assets adheres to the principle of least privilege.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.3.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-3-2
asvs_ref: v5.0.0-13.3.2
level: L2
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.3.2] Verify that access to secret assets adheres to the principle of least privilege.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.3.3  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that all cryptographic operations are performed using an isolated security module (such as a vault or hardware security module) to securely manage and protect key material from exposure outside of the security module.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.3.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-3-3
asvs_ref: v5.0.0-13.3.3
level: L3
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.3.3] Verify that all cryptographic operations are performed using an isolated security module (such as a vault or hardware security module) to securely manage and protect key material from exposure outside of the security module.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.3.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that secrets are configured to expire and be rotated based on the application's documentation.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.3.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-3-4
asvs_ref: v5.0.0-13.3.4
level: L3
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.3.4] Verify that secrets are configured to expire and be rotated based on the application's documentation.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

## V13.4 Unintended Information Leakage

**官方章节链接**: [V13.4 Unintended Information Leakage](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md#v134-unintended-information-leakage)

### v5.0.0-13.4.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that the application is deployed either without any source control metadata, including the .git or .svn folders, or in a way that these folders are inaccessible both externally and to the application itself.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.4.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-4-1
asvs_ref: v5.0.0-13.4.1
level: L1
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.4.1] Verify that the application is deployed either without any source control metadata, including the .git or .svn folders, or in a way that these folders are inaccessible both externally and to the application itself.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.4.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that debug modes are disabled for all components in production environments to prevent exposure of debugging features and information leakage.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.4.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-4-2
asvs_ref: v5.0.0-13.4.2
level: L2
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.4.2] Verify that debug modes are disabled for all components in production environments to prevent exposure of debugging features and information leakage.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.4.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that web servers do not expose directory listings to clients unless explicitly intended.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.4.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-4-3
asvs_ref: v5.0.0-13.4.3
level: L2
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.4.3] Verify that web servers do not expose directory listings to clients unless explicitly intended.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.4.4  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that using the HTTP TRACE method is not supported in production environments, to avoid potential information leakage.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.4.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-4-4
asvs_ref: v5.0.0-13.4.4
level: L2
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.4.4] Verify that using the HTTP TRACE method is not supported in production environments, to avoid potential information leakage.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.4.5  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that documentation (such as for internal APIs) and monitoring endpoints are not exposed unless explicitly intended.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.4.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-4-5
asvs_ref: v5.0.0-13.4.5
level: L2
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.4.5] Verify that documentation (such as for internal APIs) and monitoring endpoints are not exposed unless explicitly intended.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.4.6  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the application does not expose detailed version information of backend components.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.4.6)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-4-6
asvs_ref: v5.0.0-13.4.6
level: L3
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.4.6] Verify that the application does not expose detailed version information of backend components.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```

### v5.0.0-13.4.7  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the web tier is configured to only serve files with specific file extensions to prevent unintentional information, configuration, and source code leakage.

**出处**: [0x22-V13-Configuration.md (v5.0.0-13.4.7)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V13-13-4-7
asvs_ref: v5.0.0-13.4.7
level: L3
category: V13 Configuration
intent: |
  [ASVS v5.0.0-13.4.7] Verify that the web tier is configured to only serve files with specific file extensions to prevent unintentional information, configuration, and source code leakage.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
license: CC BY-SA 4.0
```


---
*本章共 21 条 ASVS 需求，全部来自 [0x22-V13-Configuration.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)*