# 通用化：同时支持多 repo 和 monorepo 两种代码布局

## Status

Accepted

## Context

工具一开始的设计假设是"每个服务一个独立 git repo"（多 repo 模式，如目标项目 `aigs/middleground/*`）。但工具的实际使用场景应该是通用型的——其他团队/项目可能采用：

- 真正的 monorepo（多个服务共享一个 git，各自在子目录里）
- 混合布局（部分服务独立 repo，部分服务在共享 repo 子目录里）

如果数据模型只接受"一个服务 = 一个 repo_url"，工具就锁死在多 repo 模式，无法服务 monorepo 项目。

## Decision

服务的代码位置统一抽象为三元组：

```
(repo_url, ref, path_in_repo)
```

- 多 repo 模式：`path_in_repo = "."`
- monorepo 模式：多个服务共享 `repo_url`，各自 `path_in_repo` 指向各自子目录
- 服务组 (Service Group) 与 git 仓库解耦：服务组是逻辑概念，跨 repo 边界也成立

Webhook 处理路径也要相应通用化：

- 多 repo 一次 push 只影响一个服务
- monorepo 一次 push 可能同时影响多个服务（需要按改动文件路径反查映射到哪些服务）

## Consequences

- 数据模型多一个 `path_in_repo` 字段，所有源码访问层（`source/`）必须考虑子路径
- Webhook 处理需要"变更文件 → 涉及服务"的反查逻辑
- 服务组的边界定义需要配置化，不能假设 = GitLab namespace
- 好处：工具天然能服务任意结构的项目，开源/商用都不被布局选项卡住
