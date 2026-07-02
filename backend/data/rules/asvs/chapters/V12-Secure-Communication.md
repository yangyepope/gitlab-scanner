# V12 Secure Communication — AI 扫描规则库

> **来源**: OWASP Application Security Verification Standard 5.0.0  
> **官方源文件**: [0x21-V12-Secure-Communication.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)  
> **License**: CC BY-SA 4.0  
> **本章中文类别**: 安全通信 — TLS 版本、证书校验、HSTS  
> **引用格式**: `v5.0.0-<chapter>.<section>.<requirement>` (官方约定)

## Control Objective (官方原文)

> This chapter includes requirements related to the specific mechanisms that should be in place to protect data in transit, both between an end-user client and a backend service, as well as between internal and backend services. The general concepts promoted by this chapter include: * Ensuring that communications are encrypted externally, and ideally internally as well. * Configuring encryption mechanisms using the latest guidance, including preferred algorithms and ciphers. * Ensuring that communications are not being intercepted by unauthorized parties through the use of signed certificates. In addition to outlining general principles and best practices, the ASVS also provides more in-depth technical information about cryptographic strength in Appendix C - Cryptography Standards.

---

## V12.1 General TLS Security Guidance

**官方章节链接**: [V12.1 General TLS Security Guidance](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md#v121-general-tls-security-guidance)

### v5.0.0-12.1.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that only the latest recommended versions of the TLS protocol are enabled, such as TLS 1.2 and TLS 1.3. The latest version of the TLS protocol must be the preferred option.

**出处**: [0x21-V12-Secure-Communication.md (v5.0.0-12.1.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V12-12-1-1
asvs_ref: v5.0.0-12.1.1
level: L1
category: V12 Secure Communication
intent: |
  [ASVS v5.0.0-12.1.1] Verify that only the latest recommended versions of the TLS protocol are enabled, such as TLS 1.2 and TLS 1.3. The latest version of the TLS protocol must be the preferred option.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
license: CC BY-SA 4.0
```

### v5.0.0-12.1.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that only recommended cipher suites are enabled, with the strongest cipher suites set as preferred. L3 applications must only support cipher suites which provide forward secrecy.

**出处**: [0x21-V12-Secure-Communication.md (v5.0.0-12.1.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V12-12-1-2
asvs_ref: v5.0.0-12.1.2
level: L2
category: V12 Secure Communication
intent: |
  [ASVS v5.0.0-12.1.2] Verify that only recommended cipher suites are enabled, with the strongest cipher suites set as preferred. L3 applications must only support cipher suites which provide forward secrecy.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
license: CC BY-SA 4.0
```

### v5.0.0-12.1.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application validates that mTLS client certificates are trusted before using the certificate identity for authentication or authorization.

**出处**: [0x21-V12-Secure-Communication.md (v5.0.0-12.1.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V12-12-1-3
asvs_ref: v5.0.0-12.1.3
level: L2
category: V12 Secure Communication
intent: |
  [ASVS v5.0.0-12.1.3] Verify that the application validates that mTLS client certificates are trusted before using the certificate identity for authentication or authorization.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
license: CC BY-SA 4.0
```

### v5.0.0-12.1.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that proper certification revocation, such as Online Certificate Status Protocol (OCSP) Stapling, is enabled and configured.

**出处**: [0x21-V12-Secure-Communication.md (v5.0.0-12.1.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V12-12-1-4
asvs_ref: v5.0.0-12.1.4
level: L3
category: V12 Secure Communication
intent: |
  [ASVS v5.0.0-12.1.4] Verify that proper certification revocation, such as Online Certificate Status Protocol (OCSP) Stapling, is enabled and configured.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
license: CC BY-SA 4.0
```

### v5.0.0-12.1.5  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that Encrypted Client Hello (ECH) is enabled in the application's TLS settings to prevent exposure of sensitive metadata, such as the Server Name Indication (SNI), during TLS handshake processes.

**出处**: [0x21-V12-Secure-Communication.md (v5.0.0-12.1.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V12-12-1-5
asvs_ref: v5.0.0-12.1.5
level: L3
category: V12 Secure Communication
intent: |
  [ASVS v5.0.0-12.1.5] Verify that Encrypted Client Hello (ECH) is enabled in the application's TLS settings to prevent exposure of sensitive metadata, such as the Server Name Indication (SNI), during TLS handshake processes.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
license: CC BY-SA 4.0
```

## V12.2 HTTPS Communication with External Facing Services

**官方章节链接**: [V12.2 HTTPS Communication with External Facing Services](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md#v122-https-communication-with-external-facing-services)

### v5.0.0-12.2.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that TLS is used for all connectivity between a client and external facing, HTTP-based services, and does not fall back to insecure or unencrypted communications.

**出处**: [0x21-V12-Secure-Communication.md (v5.0.0-12.2.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V12-12-2-1
asvs_ref: v5.0.0-12.2.1
level: L1
category: V12 Secure Communication
intent: |
  [ASVS v5.0.0-12.2.1] Verify that TLS is used for all connectivity between a client and external facing, HTTP-based services, and does not fall back to insecure or unencrypted communications.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
license: CC BY-SA 4.0
```

### v5.0.0-12.2.2  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that external facing services use publicly trusted TLS certificates.

**出处**: [0x21-V12-Secure-Communication.md (v5.0.0-12.2.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V12-12-2-2
asvs_ref: v5.0.0-12.2.2
level: L1
category: V12 Secure Communication
intent: |
  [ASVS v5.0.0-12.2.2] Verify that external facing services use publicly trusted TLS certificates.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
license: CC BY-SA 4.0
```

## V12.3 General Service to Service Communication Security

**官方章节链接**: [V12.3 General Service to Service Communication Security](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md#v123-general-service-to-service-communication-security)

### v5.0.0-12.3.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that an encrypted protocol such as TLS is used for all inbound and outbound connections to and from the application, including monitoring systems, management tools, remote access and SSH, middleware, databases, mainframes, partner systems, or external APIs. The server must not fall back to insecure or unencrypted protocols.

**出处**: [0x21-V12-Secure-Communication.md (v5.0.0-12.3.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V12-12-3-1
asvs_ref: v5.0.0-12.3.1
level: L2
category: V12 Secure Communication
intent: |
  [ASVS v5.0.0-12.3.1] Verify that an encrypted protocol such as TLS is used for all inbound and outbound connections to and from the application, including monitoring systems, management tools, remote access and SSH, middleware, databases, mainframes, partner systems, or external APIs. The server must not fall back to insecure or unencrypted protocols.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
license: CC BY-SA 4.0
```

### v5.0.0-12.3.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that TLS clients validate certificates received before communicating with a TLS server.

**出处**: [0x21-V12-Secure-Communication.md (v5.0.0-12.3.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V12-12-3-2
asvs_ref: v5.0.0-12.3.2
level: L2
category: V12 Secure Communication
intent: |
  [ASVS v5.0.0-12.3.2] Verify that TLS clients validate certificates received before communicating with a TLS server.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
license: CC BY-SA 4.0
```

### v5.0.0-12.3.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that TLS or another appropriate transport encryption mechanism used for all connectivity between internal, HTTP-based services within the application, and does not fall back to insecure or unencrypted communications.

**出处**: [0x21-V12-Secure-Communication.md (v5.0.0-12.3.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V12-12-3-3
asvs_ref: v5.0.0-12.3.3
level: L2
category: V12 Secure Communication
intent: |
  [ASVS v5.0.0-12.3.3] Verify that TLS or another appropriate transport encryption mechanism used for all connectivity between internal, HTTP-based services within the application, and does not fall back to insecure or unencrypted communications.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
license: CC BY-SA 4.0
```

### v5.0.0-12.3.4  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that TLS connections between internal services use trusted certificates. Where internally generated or self-signed certificates are used, the consuming service must be configured to only trust specific internal CAs and specific self-signed certificates.

**出处**: [0x21-V12-Secure-Communication.md (v5.0.0-12.3.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V12-12-3-4
asvs_ref: v5.0.0-12.3.4
level: L2
category: V12 Secure Communication
intent: |
  [ASVS v5.0.0-12.3.4] Verify that TLS connections between internal services use trusted certificates. Where internally generated or self-signed certificates are used, the consuming service must be configured to only trust specific internal CAs and specific self-signed certificates.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
license: CC BY-SA 4.0
```

### v5.0.0-12.3.5  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that services communicating internally within a system (intra-service communications) use strong authentication to ensure that each endpoint is verified. Strong authentication methods, such as TLS client authentication, must be employed to ensure identity, using public-key infrastructure and mechanisms that are resistant to replay attacks. For microservice architectures, consider using a service mesh to simplify certificate management and enhance security.

**出处**: [0x21-V12-Secure-Communication.md (v5.0.0-12.3.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V12-12-3-5
asvs_ref: v5.0.0-12.3.5
level: L3
category: V12 Secure Communication
intent: |
  [ASVS v5.0.0-12.3.5] Verify that services communicating internally within a system (intra-service communications) use strong authentication to ensure that each endpoint is verified. Strong authentication methods, such as TLS client authentication, must be employed to ensure identity, using public-key infrastructure and mechanisms that are resistant to replay attacks. For microservice architectures, consider using a service mesh to simplify certificate management and enhance security.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
license: CC BY-SA 4.0
```


---
*本章共 12 条 ASVS 需求，全部来自 [0x21-V12-Secure-Communication.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)*