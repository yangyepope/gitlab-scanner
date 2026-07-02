# 目标系统拓扑（通用 + 实例）

> 工具要服务的"被扫描系统"长什么样。展示三种典型布局，证明工具的通用性。

## 通用模型：服务组与代码位置解耦

```mermaid
flowchart TB
    subgraph SG["Service Group (逻辑概念)"]
        direction LR
        S1["Service A"]
        S2["Service B"]
        S3["Service C"]
        S4["Service D"]

        S1 -.HTTP/gRPC.-> S2
        S2 -.HTTP/gRPC.-> S3
        S1 -.HTTP/gRPC.-> S3
        S3 -.HTTP/gRPC.-> S4
    end

    subgraph CODE["代码位置层 (Code Location)"]
        direction TB
        L1["Service A<br/>repo_url=A.git, path=."]
        L2["Service B<br/>repo_url=B.git, path=."]
        L3["Service C<br/>repo_url=monorepo.git, path=services/c"]
        L4["Service D<br/>repo_url=monorepo.git, path=services/d"]
    end

    S1 --- L1
    S2 --- L2
    S3 --- L3
    S4 --- L4
```

**核心：** 服务组成员关系跟它们的代码住在哪里**没有强绑定**。一个组里既可以有独立 repo 的服务，也可以有 monorepo 子目录里的服务。

---

## 布局模式 1：多 Repo（目标项目 `aigs/middleground/*`）

```mermaid
flowchart LR
    subgraph GL1["GitLab namespace: aigs/middleground"]
        direction TB
        R1[("aam-parent.git<br/>📦 library")]
        R2[("sts.git<br/>🚀 service")]
        R3[("authz.git<br/>🚀 service")]
        R4[("mdm.git<br/>🚀 service")]
        R5[("resource.git<br/>🚀 service")]
        R6[("parafga.git<br/>🚀 service")]
        R7[("config.git<br/>🚀 service")]
        R8[("tag.git<br/>🚀 service")]
        R9[("tap.git<br/>🚀 service")]
        R10[("audit-investigation.git<br/>🚀 service")]
        R11[("aggregates.git<br/>🚀 service<br/>Go + Node")]
    end

    R2 -.depends.-> R1
    R3 -.depends.-> R1
    R4 -.depends.-> R1
    R5 -.depends.-> R1

    R2 ===|HTTP| R3
    R2 ===|HTTP| R4
    R3 ===|HTTP| R6
    R10 ===|HTTP| R3

    classDef library fill:#fef3c7,stroke:#f59e0b
    classDef service fill:#dbeafe,stroke:#3b82f6
    classDef multilang fill:#fce7f3,stroke:#ec4899

    class R1 library
    class R2,R3,R4,R5,R6,R7,R8,R9,R10 service
    class R11 multilang
```

**特征：**
- 每个服务一个独立 git，独立 webhook 触发
- 一次 push 只影响一个服务
- aam-parent 作为公共库（Maven 依赖）被其他服务引用
- aggregates 多语言混合（Go + Node）

**扫描器读这种结构需要：**
- 每个服务在清单里独立一条记录
- `path_in_repo = "."`
- 跨服务调用链：靠 URL 字面量 + 接口清单匹配

---

## 布局模式 2：纯 Monorepo

```mermaid
flowchart LR
    subgraph GL2["GitLab: company/super-monorepo.git"]
        direction TB
        ROOT[/"/"/]
        ROOT --> P1[/"services/web-api/"/]
        ROOT --> P2[/"services/payment/"/]
        ROOT --> P3[/"services/notify/"/]
        ROOT --> P4[/"packages/shared/"/]
        ROOT --> P5[/"frontend/"/]
    end

    P1 -.depends.-> P4
    P2 -.depends.-> P4
    P3 -.depends.-> P4

    P5 ===|HTTP| P1
    P1 ===|HTTP| P2
    P1 ===|HTTP| P3

    classDef library fill:#fef3c7,stroke:#f59e0b
    classDef service fill:#dbeafe,stroke:#3b82f6
    classDef frontend fill:#dcfce7,stroke:#10b981

    class P4 library
    class P1,P2,P3 service
    class P5 frontend
```

**特征：**
- 一个 git，多个服务在子目录
- 一次 push 可能同时影响多个服务（看改动哪些文件）
- 共享库 (`packages/shared`) 在仓库内
- 前后端可能在同一 monorepo

**扫描器读这种结构需要：**
- 同一 `repo_url`，每个服务 `path_in_repo` 不同
- Webhook 处理：变更文件路径 → 反查哪些服务受影响
- 跨服务调用链：同上，URL 字面量 + 接口清单匹配

---

## 布局模式 3：混合模式

```mermaid
flowchart LR
    subgraph GL3["GitLab"]
        direction TB
        subgraph M3["mono.git"]
            MP1[/"services/svc-a"/]
            MP2[/"services/svc-b"/]
            MP3[/"shared/"/]
        end
        IR1[("standalone-svc-c.git")]
        IR2[("standalone-svc-d.git")]
    end

    MP1 -.depends.-> MP3
    MP2 -.depends.-> MP3

    MP1 ===|HTTP| IR1
    IR1 ===|HTTP| IR2
    MP2 ===|HTTP| IR1

    classDef library fill:#fef3c7,stroke:#f59e0b
    classDef service fill:#dbeafe,stroke:#3b82f6

    class MP3 library
    class MP1,MP2,IR1,IR2 service
```

**特征：**
- 同一个 service group 里，svc-a/b 在 monorepo 子目录，svc-c/d 各自独立 repo
- 真实大型项目常见（历史原因部分服务还在 monorepo，部分已拆出来）

**扫描器读这种结构需要：**
- 数据模型必须支持混合，不能假设"一个 group 全部一种布局"
- 同一 group 内不同服务的 `repo_url` 可以相同或不同

---

## 工具支持这三种模式的关键约定

```
1. 服务组 = 逻辑配置，与 git 布局解耦
2. 服务 = 由 (name, repo_url, ref, path_in_repo, language, framework, ...) 描述
3. Webhook → 服务的映射：
   - 多 repo 模式：repo_url 唯一对应一个服务
   - monorepo 模式：repo_url + 改动文件路径 → 多个服务
4. 跨服务追踪：服务组内任意两个服务都可以追，不看 git 边界
```
