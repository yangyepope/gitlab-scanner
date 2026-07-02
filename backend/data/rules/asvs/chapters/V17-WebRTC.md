# V17 WebRTC — AI 扫描规则库

> **来源**: OWASP Application Security Verification Standard 5.0.0  
> **官方源文件**: [0x26-V17-WebRTC.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)  
> **License**: CC BY-SA 4.0  
> **本章中文类别**: WebRTC — ICE、DTLS-SRTP、TURN 服务、信令  
> **引用格式**: `v5.0.0-<chapter>.<section>.<requirement>` (官方约定)

## Control Objective (官方原文)

> Web Real-Time Communication (WebRTC) enables real-time voice, video, and data exchange in modern applications. As adoption increases, securing WebRTC infrastructure becomes critical. This section provides security requirements for stakeholders who develop, host, or integrate WebRTC systems. The WebRTC market can be broadly categorized into three segments: 1. Product Developers: Proprietary and open-source vendors that create and supply WebRTC products and solutions. Their focus is on developing robust and secure WebRTC technologies that can be used by others. 2. Communication Platforms as a Service (CPaaS): Providers that offer APIs, SDKs, and the necessary infrastructure or platforms to enable WebRTC functionalities. CPaaS providers may use products from the first category or develop their own WebRTC software to offer these services. 3. Service Providers: Organizations that leverage products from product developers or CPaaS providers, or develop their own WebRTC solutions. They create and implement applications for online conferencing, healthcare, e-learning, and other domains where real-time communication is crucial. The security requirements outlined here are primarily focused on Product Developers, CPaaS, and Service Providers who: * Utilize open-source solutions to build their WebRTC applications. * Use commercial WebRTC products as part of their infrastructure. * Use internally developed WebRTC solutions or integrate various components into a cohesive service offering. It is important to note that these security requirements do not apply to developers who exclusively use SDKs and APIs provided by CPaaS vendors. For such developers, the CPaaS providers are typically responsible for most of the underlying security concerns within their platforms, and a generic security standard like ASVS may not fully address their needs.

---

## V17.1 TURN Server

**官方章节链接**: [V17.1 TURN Server](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md#v171-turn-server)

### v5.0.0-17.1.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the Traversal Using Relays around NAT (TURN) service only allows access to IP addresses that are not reserved for special purposes (e.g., internal networks, broadcast, loopback). Note that this applies to both IPv4 and IPv6 addresses.

**出处**: [0x26-V17-WebRTC.md (v5.0.0-17.1.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V17-17-1-1
asvs_ref: v5.0.0-17.1.1
level: L2
category: V17 WebRTC
intent: |
  [ASVS v5.0.0-17.1.1] Verify that the Traversal Using Relays around NAT (TURN) service only allows access to IP addresses that are not reserved for special purposes (e.g., internal networks, broadcast, loopback). Note that this applies to both IPv4 and IPv6 addresses.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md
license: CC BY-SA 4.0
```

### v5.0.0-17.1.2  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the Traversal Using Relays around NAT (TURN) service is not susceptible to resource exhaustion when legitimate users attempt to open a large number of ports on the TURN server.

**出处**: [0x26-V17-WebRTC.md (v5.0.0-17.1.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V17-17-1-2
asvs_ref: v5.0.0-17.1.2
level: L3
category: V17 WebRTC
intent: |
  [ASVS v5.0.0-17.1.2] Verify that the Traversal Using Relays around NAT (TURN) service is not susceptible to resource exhaustion when legitimate users attempt to open a large number of ports on the TURN server.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md
license: CC BY-SA 4.0
```

## V17.2 Media

**官方章节链接**: [V17.2 Media](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md#v172-media)

### v5.0.0-17.2.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the key for the Datagram Transport Layer Security (DTLS) certificate is managed and protected based on the documented policy for management of cryptographic keys.

**出处**: [0x26-V17-WebRTC.md (v5.0.0-17.2.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V17-17-2-1
asvs_ref: v5.0.0-17.2.1
level: L2
category: V17 WebRTC
intent: |
  [ASVS v5.0.0-17.2.1] Verify that the key for the Datagram Transport Layer Security (DTLS) certificate is managed and protected based on the documented policy for management of cryptographic keys.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md
license: CC BY-SA 4.0
```

### v5.0.0-17.2.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the media server is configured to use and support approved Datagram Transport Layer Security (DTLS) cipher suites and a secure protection profile for the DTLS Extension for establishing keys for the Secure Real-time Transport Protocol (DTLS-SRTP).

**出处**: [0x26-V17-WebRTC.md (v5.0.0-17.2.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V17-17-2-2
asvs_ref: v5.0.0-17.2.2
level: L2
category: V17 WebRTC
intent: |
  [ASVS v5.0.0-17.2.2] Verify that the media server is configured to use and support approved Datagram Transport Layer Security (DTLS) cipher suites and a secure protection profile for the DTLS Extension for establishing keys for the Secure Real-time Transport Protocol (DTLS-SRTP).
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md
license: CC BY-SA 4.0
```

### v5.0.0-17.2.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that Secure Real-time Transport Protocol (SRTP) authentication is checked at the media server to prevent Real-time Transport Protocol (RTP) injection attacks from leading to either a Denial of Service condition or audio or video media insertion into media streams.

**出处**: [0x26-V17-WebRTC.md (v5.0.0-17.2.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V17-17-2-3
asvs_ref: v5.0.0-17.2.3
level: L2
category: V17 WebRTC
intent: |
  [ASVS v5.0.0-17.2.3] Verify that Secure Real-time Transport Protocol (SRTP) authentication is checked at the media server to prevent Real-time Transport Protocol (RTP) injection attacks from leading to either a Denial of Service condition or audio or video media insertion into media streams.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md
license: CC BY-SA 4.0
```

### v5.0.0-17.2.4  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the media server is able to continue processing incoming media traffic when encountering malformed Secure Real-time Transport Protocol (SRTP) packets.

**出处**: [0x26-V17-WebRTC.md (v5.0.0-17.2.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V17-17-2-4
asvs_ref: v5.0.0-17.2.4
level: L2
category: V17 WebRTC
intent: |
  [ASVS v5.0.0-17.2.4] Verify that the media server is able to continue processing incoming media traffic when encountering malformed Secure Real-time Transport Protocol (SRTP) packets.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md
license: CC BY-SA 4.0
```

### v5.0.0-17.2.5  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the media server is able to continue processing incoming media traffic during a flood of Secure Real-time Transport Protocol (SRTP) packets from legitimate users.

**出处**: [0x26-V17-WebRTC.md (v5.0.0-17.2.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V17-17-2-5
asvs_ref: v5.0.0-17.2.5
level: L3
category: V17 WebRTC
intent: |
  [ASVS v5.0.0-17.2.5] Verify that the media server is able to continue processing incoming media traffic during a flood of Secure Real-time Transport Protocol (SRTP) packets from legitimate users.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md
license: CC BY-SA 4.0
```

### v5.0.0-17.2.6  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the media server is not susceptible to the "ClientHello" Race Condition vulnerability in Datagram Transport Layer Security (DTLS) by checking if the media server is publicly known to be vulnerable or by performing the race condition test.

**出处**: [0x26-V17-WebRTC.md (v5.0.0-17.2.6)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V17-17-2-6
asvs_ref: v5.0.0-17.2.6
level: L3
category: V17 WebRTC
intent: |
  [ASVS v5.0.0-17.2.6] Verify that the media server is not susceptible to the "ClientHello" Race Condition vulnerability in Datagram Transport Layer Security (DTLS) by checking if the media server is publicly known to be vulnerable or by performing the race condition test.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md
license: CC BY-SA 4.0
```

### v5.0.0-17.2.7  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that any audio or video recording mechanisms associated with the media server are able to continue processing incoming media traffic during a flood of Secure Real-time Transport Protocol (SRTP) packets from legitimate users.

**出处**: [0x26-V17-WebRTC.md (v5.0.0-17.2.7)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V17-17-2-7
asvs_ref: v5.0.0-17.2.7
level: L3
category: V17 WebRTC
intent: |
  [ASVS v5.0.0-17.2.7] Verify that any audio or video recording mechanisms associated with the media server are able to continue processing incoming media traffic during a flood of Secure Real-time Transport Protocol (SRTP) packets from legitimate users.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md
license: CC BY-SA 4.0
```

### v5.0.0-17.2.8  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the Datagram Transport Layer Security (DTLS) certificate is checked against the Session Description Protocol (SDP) fingerprint attribute, terminating the media stream if the check fails, to ensure the authenticity of the media stream.

**出处**: [0x26-V17-WebRTC.md (v5.0.0-17.2.8)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V17-17-2-8
asvs_ref: v5.0.0-17.2.8
level: L3
category: V17 WebRTC
intent: |
  [ASVS v5.0.0-17.2.8] Verify that the Datagram Transport Layer Security (DTLS) certificate is checked against the Session Description Protocol (SDP) fingerprint attribute, terminating the media stream if the check fails, to ensure the authenticity of the media stream.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md
license: CC BY-SA 4.0
```

## V17.3 Signaling

**官方章节链接**: [V17.3 Signaling](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md#v173-signaling)

### v5.0.0-17.3.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the signaling server is able to continue processing legitimate incoming signaling messages during a flood attack. This should be achieved by implementing rate limiting at the signaling level.

**出处**: [0x26-V17-WebRTC.md (v5.0.0-17.3.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V17-17-3-1
asvs_ref: v5.0.0-17.3.1
level: L2
category: V17 WebRTC
intent: |
  [ASVS v5.0.0-17.3.1] Verify that the signaling server is able to continue processing legitimate incoming signaling messages during a flood attack. This should be achieved by implementing rate limiting at the signaling level.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md
license: CC BY-SA 4.0
```

### v5.0.0-17.3.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that the signaling server is able to continue processing legitimate signaling messages when encountering malformed signaling message that could cause a denial of service condition. This could include implementing input validation, safely handling integer overflows, preventing buffer overflows, and employing other robust error-handling techniques.

**出处**: [0x26-V17-WebRTC.md (v5.0.0-17.3.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V17-17-3-2
asvs_ref: v5.0.0-17.3.2
level: L2
category: V17 WebRTC
intent: |
  [ASVS v5.0.0-17.3.2] Verify that the signaling server is able to continue processing legitimate signaling messages when encountering malformed signaling message that could cause a denial of service condition. This could include implementing input validation, safely handling integer overflows, preventing buffer overflows, and employing other robust error-handling techniques.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md
license: CC BY-SA 4.0
```


---
*本章共 12 条 ASVS 需求，全部来自 [0x26-V17-WebRTC.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x26-V17-WebRTC.md)*