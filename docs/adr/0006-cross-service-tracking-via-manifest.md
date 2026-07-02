# 跨服务追踪 = 服务组清单 + 静态分析（不依赖运行时流量）

## Status

Accepted

**消费方扩展**:[ADR-0015](0015-final-scan-architecture.md) §6 把"跨服务追踪"纳入 AI 扫描时的 scope 输入（Feign 出站表 + 接口表 join 出对端 scope）。本 ADR 的核心机制保持有效。

## Context

工具要支持"接口为基准 + 跨服务调用链"（见 ADR-0005）。但跨服务追踪是公认的难题：

- 服务间通信走 HTTP/gRPC/MQ，调用方代码里只有一个 URL 字符串
- Semgrep / CodeQL 即使各自跑得很好，也都不会自动跨服务边界追污点流
- 已有的运行时数据源（流量采集平台）虽然能提供精确的服务间调用证据，但**本期不依赖它**

桥接跨服务调用链的方案有：

- A. URL 字面量静态分析（扫客户端调用代码里的 URL 字符串）
- B. 服务发现 / 配置中心数据
- C. 流量平台真实数据（最准，但本期不用）
- D. AI 推断（兜底）
- E. 手工映射表（维护成本高）

## Decision

**Phase 1 跨服务桥接走纯静态分析路线**，基于一份**服务组清单（Service Group Manifest）**：

```
服务组 (Service Group)
  = 一组互相通信、共同构成系统的服务的集合
  与 git 仓库布局解耦（见 ADR-0001）

服务组清单 = 三层数据：
  
  静态层：服务列表 + 每个服务的元信息
    - name, repo_url, ref, path_in_repo
    - language, framework
    - internal_url (用于跨服务 URL 匹配)
  
  动态层：扫描时从代码提取
    - interfaces[]：每个服务暴露的接口清单
    - outbound_calls[]：每个服务发起的对外调用
  
  派生层：cross_service_links
    - 由 outbound_calls 匹配 interfaces 计算得出
    - 标"unresolved"的部分单独入库
```

桥接策略优先级：

1. **主路**：A（URL 字面量静态分析）+ 服务组清单内接口匹配
2. **兜底**：D（AI 推断）—— 变量化 URL、动态拼接处由 AI 看代码上下文推断
3. **Phase 1 不用**：B（服务发现）、C（流量平台）、E（手工映射）

服务组的定义：

- 不绑定 GitLab namespace
- 由配置/Web UI 显式声明哪些服务属于同一组
- 同组内任意服务间允许跨服务追踪，跨组不追

## Consequences

- 服务组清单是 Phase 1 的核心数据模型，必须先实现才能做跨服务
- 静态分析的精度天花板低于流量数据，跨服务链路标"置信度"（高/中/低）
- 变量化 URL（如 `restTemplate.post(serviceRegistry.lookup(name) + path, ...)`）只能 AI 推断，标低置信度
- 报告诚实标注跨服务边界处的不确定性
- Phase 2 接入流量平台时，可直接增强本层的派生数据，向后兼容
- 服务组清单的维护是另一个子问题（初始化策略、增量更新、监控等），待单独讨论
