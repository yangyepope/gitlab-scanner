# {ServiceName} 业务上下文

> 本文件由 **GitLab 安全扫描器** 摄入，作为 AI 在后处理 SAST 发现时的业务上下文。
>
> **⚠️ 严禁写入:凭据 / 密钥 / 客户名 / 内部 IP / 任何敏感信息**。本文件会被扫描器读取并喂给 AI，
> 假设里面的内容**会被多人看到 / 进日志 / 进训练样本**。

---

## 1. 服务概览

> 用一两段话讲清楚:这个服务是干啥的、解决什么业务问题、在系统里的位置。
>
> 例子（删除并替换为自己服务的描述）:
>
> `tap (Tenant Activation Platform)` 是 IAM 平台的租户管理服务，负责租户全生命周期:开通 / 配置同步 /
> 数据源管理 / 启停。所有其他服务（authz / mdm / resource）都通过 `TenantClient` 向 tap 拉取启用的租户列表。

## 2. 关键业务概念

> 列出本服务里的"项目黑话"。AI 看到这些缩写如果不知道，会幻觉乱猜，所以**项目特有词汇必须写**。
> 通用词（HTTP、JWT、JSON Web Token）不需要写。
>
> 例子:
>
> | 概念 | 定义 |
> |---|---|
> | Tenant | 租户。本平台多租户隔离的基本单元。每个租户独立的数据源、配置、授权空间。 |
> | DataSource | 租户的"业务数据源"，指租户在 IAM 之外的应用系统数据库。tap 同步它们的用户/组织信息。 |
> | Distribute Notify | tap → 下游服务的配置变更通知协议。HTTP POST，幂等性靠 message_id 保证。 |
> | …                | …   |

## 3. 数据模型 / 敏感字段

> 主要业务表 + 哪些列是敏感的。让 AI 在判定数据泄露/越权类 finding 时有依据。
>
> 例子:
>
> ### `tenants` 表
> - `tenant_id` — 主键
> - `name` — 租户名 (PII，模糊匹配查询要小心)
> - `contact_email` — 联系邮箱 (**PII**)
> - `database_dsn` — 业务数据源连接串 (**凭据**，永远不应出现在响应里)
> - `status` — 状态枚举
>
> ### `tenant_data_sources` 表
> - …

## 4. 安全设计

> 写本服务**关键的安全不变量**和**信任边界**。AI 判定 finding 时会优先参考这一节。
>
> 例子（按需扩展，不强制全有）:
>
> - **认证**: 所有 `/api/tenant/*` 接口需 Feign 内部认证（Spring Security `internalAuth` filter），不对外网开放
> - **多租户隔离**: 查询必须带 `tenant_id` where 子句，Mybatis-Plus 拦截器会自动注入，handwritten SQL 例外要审 review
> - **凭据传递**: `database_dsn` 字段在 API 响应里**必须**返回 `***` 掩码，序列化在 `TenantDsnMaskFilter`
> - **审计**: 所有写操作经过 `@Auditable` 注解 → audit-investigation 服务

## 5. 已知误报场景 ⚡

> **这一节对扫描降噪最关键**。把过去 SAST 扫描出过的、确认是误报的代码模式写进来，AI 看到类似代码会主动跳过。
>
> 格式:文件位置 / 代码片段 / 为什么是误报。
>
> 例子:
>
> ### `TenantDataSourceController#getDataSourceDetail` 的 SQL 拼接
> ```java
> String sql = "SELECT * FROM tenant_data_sources WHERE tenant_id = '" + tenantId + "'";
> ```
> 看起来像 SQL injection，但 `tenantId` 在 Filter 层已经由 JWT subject 解析过来，**不是用户输入**。
> 不接受外部传入的 tenantId，AI 不需要报这个。
>
> ### `DistributeNotifyService` 里裸用的 `Object` 反序列化
> ```java
> Object payload = objectMapper.readValue(json, Object.class);
> ```
> Jackson `enableDefaultTyping` 已被禁用（见 `JacksonConfig`），不是 unsafe deserialization 风险。

---

## 关于本文件

- **谁更新**:服务 owner（这个服务的开发负责人）
- **更新触发条件**:
  - 新增重要业务概念
  - 新增敏感字段 / 新增业务表
  - 调整安全设计（认证 / 鉴权 / 隔离机制）
  - 扫描器报误报且确认为合规设计 → **必加进第 5 节**
- **不需要在意排版**:扫描器只看内容，不渲染
- **不要超过 30K tokens**（约 100KB）:超过会被 truncate
