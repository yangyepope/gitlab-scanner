# 按 GitLab 组地址一键导入项目

- **编号:** FEAT-030
- **日期:** 2026-07-16
- **状态:** 已完成
- **类型:** 新功能
- **关联 PR / Issue:** —

## 需求背景

多项目上线后,新增项目需人工逐个仓库调 `POST /projects/{key}/services` 注册,再手动去 GitLab 配 webhook。仓库多(如 `iam/middleground` 18 个)时纯手工、易漏,漏配 webhook 会导致"服务已注册却拉不到代码"。目标:控制台新建项目只填一个 GitLab 组地址,后端自动发现全部仓库 → 预览 → 落库为 service → 建 webhook,并支持已有项目随时重同步拉新仓库。

## 讨论过程

- **要不要接 AI**:不需要。发现仓库/语言/默认分支全是确定性 GitLab REST 调用;`service_type`/`framework` 用默认值 + 控制台可改,不上名字启发/AI 推断(Simplicity First)。
- **交互形态**:两步——只读 `discover` 预览(供弹框勾选)+ `import` 确认落库;已有项目补填用单独 `sync-group`。
- **webhook**:导入时自动建(idempotent,按 url 去重),真正做到"只填地址就能拉";失败不阻断导入。
- **识别机制不变**:仍靠 `repo_url` 精确匹配路由。落库 `repo_url` 必须取 GitLab `http_url_to_repo`(与 `parser.py` 的 `git_http_url` 一致),否则 webhook 匹配不到 service。
- **一 repo 一项目**:沿用 [ADR-0019](../adr/0019-multi-project-isolation-boundary.md),跨项目冲突跳过并报告,不 409 整批。

## 技术实现

- 新服务 `backend/app/services/gitlab/group_import.py`:`GitLabGroupClient`(`list_group_projects` 分页枚举 / `fetch_primary_language` / `ensure_push_mr_webhook` 幂等建 hook),复用 `artifact_discovery` 的 httpx 写法。
- `backend/app/api/routes/admin.py` 新增三端点:`POST /projects/discover-group`、`POST /projects/import-group`、`POST /projects/{key}/sync-group` + Pydantic 模型 + helper(`_insert_service_row` 镜像 `create_project_service` 校验、`_create_hook`、`_discover_status`)。
- `backend/app/api/deps.py`:`get_gitlab_group_client` / `GroupClientDep`(测试注入 `app.state.gitlab_http_client`)。
- 新配置 `SCANNER_PUBLIC_URL`(`config.py` + `.env.example` + `config_store._CATEGORY`);`GITLAB_ACCESS_TOKEN` 建 hook 需 `api` 写 scope。
- 详见功能文档 [group-import](../features/group-import.md)。

## 验证方式

```bash
cd backend && pytest app/tests/services/gitlab/test_group_import.py app/tests/api/test_admin_group_import.py -q
# 全量回归:cd backend && pytest -q  → 1108 passed
```

只读路径已对真实 GitLab(`iam/middleground`)验证:返回 18 个仓库、`repo_url` 为 `.git` URL、语言真实、坏组名抛 `GroupNotFoundError`。建 webhook 为写操作,需配 `SCANNER_PUBLIC_URL` + `api` scope token 后联调确认。
