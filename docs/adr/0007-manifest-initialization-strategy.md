# 服务组清单初始化策略：分布局采取不同方式

## Status

Accepted

## Context

服务组清单（见 ADR-0006）的静态层（服务列表）需要被"初始化"——告诉工具一个服务组里都有哪些服务。

工具要通用化（ADR-0001）支持多 repo / monorepo / 混合三种布局，但这三种布局的"初始化数据源"完全不同：

- 多 repo：GitLab API 能直接列出 namespace 下所有 project，一对一就是服务
- Monorepo：GitLab API 只看到"一个 project"，但里面可能藏 1 个或 N 个服务，API 给不出来
- 混合：两种来源并存

如果用一种策略试图覆盖所有布局，要么 monorepo 漏服务，要么多 repo 强加配置负担。

## Decision

**按布局类型采用不同的初始化策略**：

```
多 repo 布局：
  → GitLab API 全自动
  → GET /api/v4/groups/{namespace}/projects
  → 每个返回的 project = 一个服务（path_in_repo = ".")
  → 零配置启动

Monorepo 布局（三选一）：
  
  A. 自动探测（agressive，零配置）
     → 拉一次 repo 内容
     → 找所有 pom.xml / package.json / go.mod / Cargo.toml 等构建文件
     → 每个构建文件视为一个候选服务
     → 缺点：误识别（非服务的 module 也会被当成服务）
  
  B. repo 内配置文件（推荐）
     → 约定 repo 根目录有 .scanner.yml
     → services 列表显式声明
     → services:
         - name: svc-a
           path: services/a
           language: java
         - name: svc-b
           path: services/b
           language: go
     → 缺点：要求项目主动适配
  
  C. Web UI 手工添加
     → 用户在工具的 Web UI 里手填服务清单
     → 万能兜底
     → 缺点：体验最差

混合布局：
  → 多 repo 部分走 GitLab API
  → monorepo 部分走 A / B / C 之一
  → 两套并用，互不干扰
  → 同一个服务组里可以同时含两类来源的服务
```

主推路径：

- 多 repo → **GitLab API 一键**
- Monorepo → **B（约定 `.scanner.yml`）为主**，A（自动探测）作为零配置兜底，C（Web UI）作为最终兜底
- 混合 → **多 repo 走 API + monorepo 走 B/A/C**

## Consequences

- 工具内部需要"布局识别器"——根据 repo 内容判断该用哪种初始化方式
- `.scanner.yml` 作为约定文件，需要定义其 schema 并在文档中声明
- 自动探测（A）需要每种语言/构建系统的识别规则（pom.xml / package.json / go.mod / Cargo.toml / Gemfile / requirements.txt / pyproject.toml / build.gradle 等）
- Web UI（C）至少要有最低限度的"清单编辑"页面，否则纯手工兜底不可用
- 初始化结果在数据库里是同一份清单，下游模块不需要知道服务来自哪种发现路径
- 服务可被"重新发现"——清单可以滚动更新，新增/删除服务能被识别
