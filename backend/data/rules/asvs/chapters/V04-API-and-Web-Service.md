# V4 API and Web Service — AI 扫描规则库

> **来源**: OWASP Application Security Verification Standard 5.0.0  
> **官方源文件**: [0x13-V4-API-and-Web-Service.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
> **License**: CC BY-SA 4.0  
> **本章中文类别**: API 与 Web 服务 — REST/GraphQL、HTTP 方法、响应内容、版本控制  
> **引用格式**: `v5.0.0-<chapter>.<section>.<requirement>` (官方约定)

## Control Objective (官方原文)

> Several considerations apply specifically to applications that expose APIs for use by web browsers or other consumers (commonly using JSON, XML, or GraphQL). This chapter covers the relevant security configurations and mechanisms that should be applied. Note that authentication, session management, and input validation concerns from other chapters also apply to APIs, so this chapter cannot be taken out of context or tested in isolation.

---

## V4.1 Generic Web Service Security

**官方章节链接**: [V4.1 Generic Web Service Security](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md#v41-generic-web-service-security)

### v5.0.0-4.1.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that every HTTP response with a message body contains a Content-Type header field that matches the actual content of the response, including the charset parameter to specify safe character encoding (e.g., UTF-8, ISO-8859-1) according to IANA Media Types, such as "text/", "/+xml" and "/xml".

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.1.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-1-1
asvs_ref: v5.0.0-4.1.1
level: L1
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.1.1] Verify that every HTTP response with a message body contains a Content-Type header field that matches the actual content of the response, including the charset parameter to specify safe character encoding (e.g., UTF-8, ISO-8859-1) according to IANA Media Types, such as "text/", "/+xml" and "/xml".
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

### v5.0.0-4.1.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that only user-facing endpoints (intended for manual web-browser access) automatically redirect from HTTP to HTTPS, while other services or endpoints do not implement transparent redirects. This is to avoid a situation where a client is erroneously sending unencrypted HTTP requests, but since the requests are being automatically redirected to HTTPS, the leakage of sensitive data goes undiscovered.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.1.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-1-2
asvs_ref: v5.0.0-4.1.2
level: L2
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.1.2] Verify that only user-facing endpoints (intended for manual web-browser access) automatically redirect from HTTP to HTTPS, while other services or endpoints do not implement transparent redirects. This is to avoid a situation where a client is erroneously sending unencrypted HTTP requests, but since the requests are being automatically redirected to HTTPS, the leakage of sensitive data goes undiscovered.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

### v5.0.0-4.1.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that any HTTP header field used by the application and set by an intermediary layer, such as a load balancer, a web proxy, or a backend-for-frontend service, cannot be overridden by the end-user. Example headers might include X-Real-IP, X-Forwarded-*, or X-User-ID.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.1.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-1-3
asvs_ref: v5.0.0-4.1.3
level: L2
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.1.3] Verify that any HTTP header field used by the application and set by an intermediary layer, such as a load balancer, a web proxy, or a backend-for-frontend service, cannot be overridden by the end-user. Example headers might include X-Real-IP, X-Forwarded-*, or X-User-ID.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

### v5.0.0-4.1.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that only HTTP methods that are explicitly supported by the application or its API (including OPTIONS during preflight requests) can be used and that unused methods are blocked.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.1.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-1-4
asvs_ref: v5.0.0-4.1.4
level: L3
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.1.4] Verify that only HTTP methods that are explicitly supported by the application or its API (including OPTIONS during preflight requests) can be used and that unused methods are blocked.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

### v5.0.0-4.1.5  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that per-message digital signatures are used to provide additional assurance on top of transport protections for requests or transactions which are highly sensitive or which traverse a number of systems.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.1.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-1-5
asvs_ref: v5.0.0-4.1.5
level: L3
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.1.5] Verify that per-message digital signatures are used to provide additional assurance on top of transport protections for requests or transactions which are highly sensitive or which traverse a number of systems.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

## V4.2 HTTP Message Structure Validation

**官方章节链接**: [V4.2 HTTP Message Structure Validation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md#v42-http-message-structure-validation)

### v5.0.0-4.2.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that all application components (including load balancers, firewalls, and application servers) determine boundaries of incoming HTTP messages using the appropriate mechanism for the HTTP version to prevent HTTP request smuggling. In HTTP/1.x, if a Transfer-Encoding header field is present, the Content-Length header must be ignored per RFC 2616. When using HTTP/2 or HTTP/3, if a Content-Length header field is present, the receiver must ensure that it is consistent with the length of the DATA frames.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.2.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-2-1
asvs_ref: v5.0.0-4.2.1
level: L2
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.2.1] Verify that all application components (including load balancers, firewalls, and application servers) determine boundaries of incoming HTTP messages using the appropriate mechanism for the HTTP version to prevent HTTP request smuggling. In HTTP/1.x, if a Transfer-Encoding header field is present, the Content-Length header must be ignored per RFC 2616. When using HTTP/2 or HTTP/3, if a Content-Length header field is present, the receiver must ensure that it is consistent with the length of the DATA frames.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

### v5.0.0-4.2.2  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that when generating HTTP messages, the Content-Length header field does not conflict with the length of the content as determined by the framing of the HTTP protocol, in order to prevent request smuggling attacks.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.2.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-2-2
asvs_ref: v5.0.0-4.2.2
level: L3
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.2.2] Verify that when generating HTTP messages, the Content-Length header field does not conflict with the length of the content as determined by the framing of the HTTP protocol, in order to prevent request smuggling attacks.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

### v5.0.0-4.2.3  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the application does not send nor accept HTTP/2 or HTTP/3 messages with connection-specific header fields such as Transfer-Encoding to prevent response splitting and header injection attacks.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.2.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-2-3
asvs_ref: v5.0.0-4.2.3
level: L3
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.2.3] Verify that the application does not send nor accept HTTP/2 or HTTP/3 messages with connection-specific header fields such as Transfer-Encoding to prevent response splitting and header injection attacks.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

### v5.0.0-4.2.4  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that the application only accepts HTTP/2 and HTTP/3 requests where the header fields and values do not contain any CR (\r), LF (\n), or CRLF (\r\n) sequences, to prevent header injection attacks.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.2.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-2-4
asvs_ref: v5.0.0-4.2.4
level: L3
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.2.4] Verify that the application only accepts HTTP/2 and HTTP/3 requests where the header fields and values do not contain any CR (\r), LF (\n), or CRLF (\r\n) sequences, to prevent header injection attacks.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

### v5.0.0-4.2.5  ![Level](https://img.shields.io/badge/Level-3-blue) `L3`

**官方原文 (Verbatim)**:

> Verify that, if the application (backend or frontend) builds and sends requests, it uses validation, sanitization, or other mechanisms to avoid creating URIs (such as for API calls) or HTTP request header fields (such as Authorization or Cookie), which are too long to be accepted by the receiving component. This could cause a denial of service, such as when sending an overly long request (e.g., a long cookie header field), which results in the server always responding with an error status.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.2.5)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-2-5
asvs_ref: v5.0.0-4.2.5
level: L3
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.2.5] Verify that, if the application (backend or frontend) builds and sends requests, it uses validation, sanitization, or other mechanisms to avoid creating URIs (such as for API calls) or HTTP request header fields (such as Authorization or Cookie), which are too long to be accepted by the receiving component. This could cause a denial of service, such as when sending an overly long request (e.g., a long cookie header field), which results in the server always responding with an error status.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

## V4.3 GraphQL

**官方章节链接**: [V4.3 GraphQL](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md#v43-graphql)

### v5.0.0-4.3.1  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that a query allowlist, depth limiting, amount limiting, or query cost analysis is used to prevent GraphQL or data layer expression Denial of Service (DoS) as a result of expensive, nested queries.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.3.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-3-1
asvs_ref: v5.0.0-4.3.1
level: L2
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.3.1] Verify that a query allowlist, depth limiting, amount limiting, or query cost analysis is used to prevent GraphQL or data layer expression Denial of Service (DoS) as a result of expensive, nested queries.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

### v5.0.0-4.3.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that GraphQL introspection queries are disabled in the production environment unless the GraphQL API is meant to be used by other parties.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.3.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-3-2
asvs_ref: v5.0.0-4.3.2
level: L2
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.3.2] Verify that GraphQL introspection queries are disabled in the production environment unless the GraphQL API is meant to be used by other parties.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

## V4.4 WebSocket

**官方章节链接**: [V4.4 WebSocket](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md#v44-websocket)

### v5.0.0-4.4.1  ![Level](https://img.shields.io/badge/Level-1-blue) `L1`

**官方原文 (Verbatim)**:

> Verify that WebSocket over TLS (WSS) is used for all WebSocket connections.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.4.1)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-4-1
asvs_ref: v5.0.0-4.4.1
level: L1
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.4.1] Verify that WebSocket over TLS (WSS) is used for all WebSocket connections.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

### v5.0.0-4.4.2  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that, during the initial HTTP WebSocket handshake, the Origin header field is checked against a list of origins allowed for the application.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.4.2)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-4-2
asvs_ref: v5.0.0-4.4.2
level: L2
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.4.2] Verify that, during the initial HTTP WebSocket handshake, the Origin header field is checked against a list of origins allowed for the application.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

### v5.0.0-4.4.3  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that, if the application's standard session management cannot be used, dedicated tokens are being used for this, which comply with the relevant Session Management security requirements.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.4.3)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-4-3
asvs_ref: v5.0.0-4.4.3
level: L2
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.4.3] Verify that, if the application's standard session management cannot be used, dedicated tokens are being used for this, which comply with the relevant Session Management security requirements.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```

### v5.0.0-4.4.4  ![Level](https://img.shields.io/badge/Level-2-blue) `L2`

**官方原文 (Verbatim)**:

> Verify that dedicated WebSocket session management tokens are initially obtained or validated through the previously authenticated HTTPS session when transitioning an existing HTTPS session to a WebSocket channel.

**出处**: [0x13-V4-API-and-Web-Service.md (v5.0.0-4.4.4)](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)  
**版权**: © OWASP Foundation, CC BY-SA 4.0

**AI 规则映射建议**:

```yaml
id: SEC-V4-4-4-4
asvs_ref: v5.0.0-4.4.4
level: L2
category: V4 API and Web Service
intent: |
  [ASVS v5.0.0-4.4.4] Verify that dedicated WebSocket session management tokens are initially obtained or validated through the previously authenticated HTTPS session when transitioning an existing HTTPS session to a WebSocket channel.
source: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md
license: CC BY-SA 4.0
```


---
*本章共 16 条 ASVS 需求，全部来自 [0x13-V4-API-and-Web-Service.md](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)*