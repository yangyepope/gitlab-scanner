# iam/middleground 组导入联调 + webhook 403 权限诊断

- **编号:** OPS-002
- **日期:** 2026-07-16
- **状态:** 已完成(webhook 待补权限后重跑)
- **类型:** 运维操作
- **关联:** [FEAT-030](FEAT-030-group-import.md)(组导入功能)

## 需求背景

FEAT-030 上线后,首次对真实新项目 `iam/middleground`(GitLab `code.paraview.cn`)做端到端联调:部署 scanner 新代码 → discover → import 18 个仓库 → 建 webhook。

## 技术实现 / 操作步骤

1. `docker compose build scanner && docker compose up -d scanner` —— 部署 FEAT-030 代码(镜像 COPY 代码,须重建;`/healthz` 11 服务正常)。
2. 经 `PUT /api/admin/config` 设 `SCANNER_PUBLIC_URL=http://192.168.51.103:8000`(本机内网 IP + scanner 端口;GitLab 在 `10.10.1.240`,跨网段;热加载生效无需重启)。
3. `POST /api/admin/projects/discover-group {"group_path":"iam/middleground"}` → 返回 18 仓库,repo_url/语言/status 正确(只读,成功)。
4. `POST /api/admin/projects/import-group`(全 18)→ **18 个服务全部 created**,落库到项目 `iam-middleground`;此步 `SCANNER_PUBLIC_URL` 尚未配时 webhook=skipped,配后走 sync 补。
5. `POST /api/admin/projects/iam-middleground/sync-group {"group_path":"iam/middleground"}` → 18 服务 already-registered,但 **webhook 全部 failed(GitLab 403 Forbidden)**。

## 根因(webhook 403)

- token 属账号 `yangye`(id 128),对 `iam/middleground` 组角色 `access_level=20`(**Reporter**),无仓库直属成员权限。
- 建 project webhook(`POST /projects/:id/hooks`)需 **Maintainer(40)+**。Reporter 只读:故 discover / 查语言(read_api)成功,写 hook 403。
- 与 token scope 无关(即便补 `api` scope,Reporter 仍建不了 hook);本 GitLab 版本无 `/personal_access_tokens/self`(404),无法直接读 scope,但角色 20 已足以解释。
- **设计验证:** webhook 失败逐仓库标 `failed` 且不中断导入,18 服务照常注册——FEAT-030 的容错(建 hook 失败不回滚服务)在生产得到验证。

## 补权限后重跑步骤(收尾)

1. 让能建 hook 的账号(对 `iam/middleground` 为 Maintainer/Owner + token 带 `api` scope)提供 token;
2. `PUT /api/admin/config {"updates":{"GITLAB_ACCESS_TOKEN":"<新token>"}}`(或控制台「全局配置」/`.env` 改);
3. 重跑 `POST /api/admin/projects/iam-middleground/sync-group {"group_path":"iam/middleground"}` → webhook 应转 created;
4. GitLab 仓库 Settings→Webhooks 确认;必要时用 `POST /projects/:id/hooks/:id/test/push_events` 验证 `10.10.1.240 → 192.168.51.103:8000` 跨网段可达。

## 验证方式

- `curl /healthz` → `{"status":"ok","services_loaded":11}`;
- `GET /api/admin/projects` → `iam-middleground` service_count=18;`aigs-middleground` 仍 11(未受影响);
- sync-group 返回体 18 条 `webhook=failed detail="403 Forbidden"`(权限修复前的预期态)。

## 收尾操作(2026-07-16)

- **删空的 `IAM` 项目**:`DELETE /api/admin/projects/IAM` → 204;该项目 0 服务、`created_by=admin`(早先控制台手建,非本次导入),用户确认后删除;剩 `aigs-middleground` + `iam-middleground`。
- **`WEBHOOK_SECRET` 换正式值**:`.env` 由占位 `test-secret-local-dev-only` 改为 `openssl rand -hex 32` 随机值,`docker compose up -d scanner` 重启生效(该字段为重启生效字段,入站校验读 `app.state.webhook_secret`,须重启;当时 webhook 尚未建,无 secret 不一致风险)。重启后 `is_overridden=False`(值来自 `.env`,单一来源)。
- **验证**:重启后 `/healthz` → `services_loaded: 29`(= 11 aigs + 18 iam-middleground),证明导入的 18 服务已进运行时 manifest。

## 备注
- ~~观察到一个空的 `IAM` 项目(0 服务,非本次创建),待确认是否清理。~~ 已删(见《收尾操作》)。
- ~~联调中 `WEBHOOK_SECRET` 为占位值~~ 已换正式随机值(见《收尾操作》)。
