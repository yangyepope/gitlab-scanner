# V11 Cryptography — AI 扫描规则库

> **来源**: OWASP Application Security Verification Standard 5.0.0  
> **官方源文件**: [0x20-V11-Cryptography.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
> **License**: CC BY-SA 4.0  
> **本章中文类别**: 密码学 — 算法、密钥管理、随机数、密钥轮换、PKI  
> **引用格式**: `v5.0.0-<chapter>.<section>.<requirement>` (官方约定)

## Control Objective (官方原文)

> The objective of this chapter is to define best practices for the general use of cryptography, as well as to instill a fundamental understanding of cryptographic principles and inspire a shift toward more resilient and modern approaches. It encourages the following: * Implementing robust cryptographic systems that fail securely, adapt to evolving threats, and are future-proof. * Utilizing cryptographic mechanisms that are both secure and aligned with industry best practices. * Maintaining a secure cryptographic key management system with appropriate access controls and auditing. * Regularly evaluating the cryptographic landscape to assess new risks and adapt algorithms accordingly. * Discovering and managing cryptographic use cases throughout the application's lifecycle to ensure that all cryptographic assets are accounted for and secured. In addition to outlining general principles and best practices, this document also provides more in-depth technical information about the requirements in Appendix C - Cryptography Standards. This includes algorithms and modes that are considered "approved" for the purposes of the requirements in this chapter. Requirements that use cryptography to solve a separate problem, such as secrets management or communications security, will be in different parts of the standard.

---

## V11.1 Cryptographic Inventory and Documentation

**官方章节链接**: [V11.1 Cryptographic Inventory and Documentation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md#v111-cryptographic-inventory-and-documentation)

### v5.0.0-11.1.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that there is a documented policy for management of cryptographic keys and a cryptographic key lifecycle that follows a key management standard such as NIST SP 800-57. This should include ensuring that keys are not overshared (for example, with more than two entities for shared secrets and more than one entity for private keys).

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.1.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-1-1
asvs_ref: v5.0.0-11.1.1
level: L2
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.1.1] Verify that there is a documented policy for management of cryptographic keys and a cryptographic key lifecycle that follows a key management standard such as NIST SP 800-57. This should include ensuring that keys are not overshared (for example, with more than two entities for shared secrets and more than one entity for private keys).
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.1.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that a cryptographic inventory is performed, maintained, regularly updated, and includes all cryptographic keys, algorithms, and certificates used by the application. It must also document where keys can and cannot be used in the system, and the types of data that can and cannot be protected using the keys.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.1.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-1-2
asvs_ref: v5.0.0-11.1.2
level: L2
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.1.2] Verify that a cryptographic inventory is performed, maintained, regularly updated, and includes all cryptographic keys, algorithms, and certificates used by the application. It must also document where keys can and cannot be used in the system, and the types of data that can and cannot be protected using the keys.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.1.3  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that cryptographic discovery mechanisms are employed to identify all instances of cryptography in the system, including encryption, hashing, and signing operations.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.1.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-1-3
asvs_ref: v5.0.0-11.1.3
level: L3
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.1.3] Verify that cryptographic discovery mechanisms are employed to identify all instances of cryptography in the system, including encryption, hashing, and signing operations.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.1.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that a cryptographic inventory is maintained. This must include a documented plan that outlines the migration path to new cryptographic standards, such as post-quantum cryptography, in order to react to future threats.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.1.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-1-4
asvs_ref: v5.0.0-11.1.4
level: L3
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.1.4] Verify that a cryptographic inventory is maintained. This must include a documented plan that outlines the migration path to new cryptographic standards, such as post-quantum cryptography, in order to react to future threats.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

## V11.2 Secure Cryptography Implementation

**官方章节链接**: [V11.2 Secure Cryptography Implementation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md#v112-secure-cryptography-implementation)

### v5.0.0-11.2.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that industry-validated implementations (including libraries and hardware-accelerated implementations) are used for cryptographic operations.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.2.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-2-1
asvs_ref: v5.0.0-11.2.1
level: L2
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.2.1] Verify that industry-validated implementations (including libraries and hardware-accelerated implementations) are used for cryptographic operations.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.2.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application is designed with crypto agility such that random number, authenticated encryption, MAC, or hashing algorithms, key lengths, rounds, ciphers and modes can be reconfigured, upgraded, or swapped at any time, to protect against cryptographic breaks. Similarly, it must also be possible to replace keys and passwords and re-encrypt data. This will allow for seamless upgrades to post-quantum cryptography (PQC), once high-assurance implementations of approved PQC schemes or standards are widely available.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.2.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-2-2
asvs_ref: v5.0.0-11.2.2
level: L2
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.2.2] Verify that the application is designed with crypto agility such that random number, authenticated encryption, MAC, or hashing algorithms, key lengths, rounds, ciphers and modes can be reconfigured, upgraded, or swapped at any time, to protect against cryptographic breaks. Similarly, it must also be possible to replace keys and passwords and re-encrypt data. This will allow for seamless upgrades to post-quantum cryptography (PQC), once high-assurance implementations of approved PQC schemes or standards are widely available.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.2.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that all cryptographic primitives utilize a minimum of 128-bits of security based on the algorithm, key size, and configuration. For example, a 256-bit ECC key provides roughly 128 bits of security where RSA requires a 3072-bit key to achieve 128 bits of security.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.2.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-2-3
asvs_ref: v5.0.0-11.2.3
level: L2
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.2.3] Verify that all cryptographic primitives utilize a minimum of 128-bits of security based on the algorithm, key size, and configuration. For example, a 256-bit ECC key provides roughly 128 bits of security where RSA requires a 3072-bit key to achieve 128 bits of security.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.2.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that all cryptographic operations are constant-time, with no 'short-circuit' operations in comparisons, calculations, or returns, to avoid leaking information.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.2.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-2-4
asvs_ref: v5.0.0-11.2.4
level: L3
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.2.4] Verify that all cryptographic operations are constant-time, with no 'short-circuit' operations in comparisons, calculations, or returns, to avoid leaking information.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.2.5  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that all cryptographic modules fail securely, and errors are handled in a way that does not enable vulnerabilities, such as Padding Oracle attacks.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.2.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-2-5
asvs_ref: v5.0.0-11.2.5
level: L3
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.2.5] Verify that all cryptographic modules fail securely, and errors are handled in a way that does not enable vulnerabilities, such as Padding Oracle attacks.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

## V11.3 Encryption Algorithms

**官方章节链接**: [V11.3 Encryption Algorithms](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md#v113-encryption-algorithms)

### v5.0.0-11.3.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that insecure block modes (e.g., ECB) and weak padding schemes (e.g., PKCS#1 v1.5) are not used.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.3.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-3-1
asvs_ref: v5.0.0-11.3.1
level: L1
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.3.1] Verify that insecure block modes (e.g., ECB) and weak padding schemes (e.g., PKCS#1 v1.5) are not used.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.3.2  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that only approved ciphers and modes such as AES with GCM are used.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.3.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-3-2
asvs_ref: v5.0.0-11.3.2
level: L1
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.3.2] Verify that only approved ciphers and modes such as AES with GCM are used.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.3.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that encrypted data is protected against unauthorized modification preferably by using an approved authenticated encryption method or by combining an approved encryption method with an approved MAC algorithm.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.3.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-3-3
asvs_ref: v5.0.0-11.3.3
level: L2
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.3.3] Verify that encrypted data is protected against unauthorized modification preferably by using an approved authenticated encryption method or by combining an approved encryption method with an approved MAC algorithm.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.3.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that nonces, initialization vectors, and other single-use numbers are not used for more than one encryption key and data-element pair. The method of generation must be appropriate for the algorithm being used.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.3.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-3-4
asvs_ref: v5.0.0-11.3.4
level: L3
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.3.4] Verify that nonces, initialization vectors, and other single-use numbers are not used for more than one encryption key and data-element pair. The method of generation must be appropriate for the algorithm being used.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.3.5  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that any combination of an encryption algorithm and a MAC algorithm is operating in encrypt-then-MAC mode.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.3.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-3-5
asvs_ref: v5.0.0-11.3.5
level: L3
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.3.5] Verify that any combination of an encryption algorithm and a MAC algorithm is operating in encrypt-then-MAC mode.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

## V11.4 Hashing and Hash-based Functions

**官方章节链接**: [V11.4 Hashing and Hash-based Functions](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md#v114-hashing-and-hash-based-functions)

### v5.0.0-11.4.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that only approved hash functions are used for general cryptographic use cases, including digital signatures, HMAC, KDF, and random bit generation. Disallowed hash functions, such as MD5, must not be used for any cryptographic purpose.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.4.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-4-1
asvs_ref: v5.0.0-11.4.1
level: L1
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.4.1] Verify that only approved hash functions are used for general cryptographic use cases, including digital signatures, HMAC, KDF, and random bit generation. Disallowed hash functions, such as MD5, must not be used for any cryptographic purpose.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.4.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that passwords are stored using an approved, computationally intensive, key derivation function (also known as a "password hashing function"), with parameter settings configured based on current guidance. The settings should balance security and performance to make brute-force attacks sufficiently challenging for the required level of security.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.4.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-4-2
asvs_ref: v5.0.0-11.4.2
level: L2
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.4.2] Verify that passwords are stored using an approved, computationally intensive, key derivation function (also known as a "password hashing function"), with parameter settings configured based on current guidance. The settings should balance security and performance to make brute-force attacks sufficiently challenging for the required level of security.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.4.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that hash functions used in digital signatures, as part of data authentication or data integrity are collision resistant and have appropriate bit-lengths. If collision resistance is required, the output length must be at least 256 bits. If only resistance to second pre-image attacks is required, the output length must be at least 128 bits.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.4.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-4-3
asvs_ref: v5.0.0-11.4.3
level: L2
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.4.3] Verify that hash functions used in digital signatures, as part of data authentication or data integrity are collision resistant and have appropriate bit-lengths. If collision resistance is required, the output length must be at least 256 bits. If only resistance to second pre-image attacks is required, the output length must be at least 128 bits.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.4.4  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the application uses approved key derivation functions with key stretching parameters when deriving secret keys from passwords. The parameters in use must balance security and performance to prevent brute-force attacks from compromising the resulting cryptographic key.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.4.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-4-4
asvs_ref: v5.0.0-11.4.4
level: L2
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.4.4] Verify that the application uses approved key derivation functions with key stretching parameters when deriving secret keys from passwords. The parameters in use must balance security and performance to prevent brute-force attacks from compromising the resulting cryptographic key.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

## V11.5 Random Values

**官方章节链接**: [V11.5 Random Values](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md#v115-random-values)

### v5.0.0-11.5.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that all random numbers and strings which are intended to be non-guessable must be generated using a cryptographically secure pseudo-random number generator (CSPRNG) and have at least 128 bits of entropy. Note that UUIDs do not respect this condition.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.5.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-5-1
asvs_ref: v5.0.0-11.5.1
level: L2
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.5.1] Verify that all random numbers and strings which are intended to be non-guessable must be generated using a cryptographically secure pseudo-random number generator (CSPRNG) and have at least 128 bits of entropy. Note that UUIDs do not respect this condition.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.5.2  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the random number generation mechanism in use is designed to work securely, even under heavy demand.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.5.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-5-2
asvs_ref: v5.0.0-11.5.2
level: L3
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.5.2] Verify that the random number generation mechanism in use is designed to work securely, even under heavy demand.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

## V11.6 Public Key Cryptography

**官方章节链接**: [V11.6 Public Key Cryptography](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md#v116-public-key-cryptography)

### v5.0.0-11.6.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that only approved cryptographic algorithms and modes of operation are used for key generation and seeding, and digital signature generation and verification. Key generation algorithms must not generate insecure keys vulnerable to known attacks, for example, RSA keys which are vulnerable to Fermat factorization.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.6.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-6-1
asvs_ref: v5.0.0-11.6.1
level: L2
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.6.1] Verify that only approved cryptographic algorithms and modes of operation are used for key generation and seeding, and digital signature generation and verification. Key generation algorithms must not generate insecure keys vulnerable to known attacks, for example, RSA keys which are vulnerable to Fermat factorization.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.6.2  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that approved cryptographic algorithms are used for key exchange (such as Diffie-Hellman) with a focus on ensuring that key exchange mechanisms use secure parameters. This will prevent attacks on the key establishment process which could lead to adversary-in-the-middle attacks or cryptographic breaks.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.6.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-6-2
asvs_ref: v5.0.0-11.6.2
level: L3
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.6.2] Verify that approved cryptographic algorithms are used for key exchange (such as Diffie-Hellman) with a focus on ensuring that key exchange mechanisms use secure parameters. This will prevent attacks on the key establishment process which could lead to adversary-in-the-middle attacks or cryptographic breaks.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

## V11.7 In-Use Data Cryptography

**官方章节链接**: [V11.7 In-Use Data Cryptography](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md#v117-in-use-data-cryptography)

### v5.0.0-11.7.1  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that full memory encryption is in use that protects sensitive data while it is in use, preventing access by unauthorized users or processes.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.7.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-7-1
asvs_ref: v5.0.0-11.7.1
level: L3
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.7.1] Verify that full memory encryption is in use that protects sensitive data while it is in use, preventing access by unauthorized users or processes.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```

### v5.0.0-11.7.2  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that data minimization ensures the minimal amount of data is exposed during processing, and ensure that data is encrypted immediately after use or as soon as feasible.

**出处**: [0x20-V11-Cryptography.md (v5.0.0-11.7.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V11-11-7-2
asvs_ref: v5.0.0-11.7.2
level: L3
category: V11 Cryptography
intent: |
  [ASVS v5.0.0-11.7.2] Verify that data minimization ensures the minimal amount of data is exposed during processing, and ensure that data is encrypted immediately after use or as soon as feasible.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md
license: CC BY-SA 4.0
```


---
*本章共 24 条 ASVS 需求，全部来自 [0x20-V11-Cryptography.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x20-V11-Cryptography.md)*