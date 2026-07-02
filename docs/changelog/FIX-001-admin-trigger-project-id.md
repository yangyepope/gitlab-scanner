# admin 手动触发 scan 无法拉源码(project_id 写死 0)

- **编号:** FIX-001
- **日期:** 2026-07-01
- **状态:** 已完成(代码 + 单测;活体验证需 GitLab token)
- **类型:** Bug修复
- **关联:** admin REST API(task #180)

## 需求背景

`POST /api/v1/admin/scan` 手动触发扫描时,合成的 `ChangeEvent` 把 `project_id` 写死为 `0`、`after_sha` 用 `manual-<时间戳>` 占位。`SourceProvider` 按 `project_id` + `sha` 调 GitLab archive 端点下载源码,因此:

- `project_id=0` → archive 端点必 404;
- `manual-<ts>` 既非真实 sha 也非 ref → 即便有 project_id 也拉不到。

结果:手动触发**只有在目标 sha 已被缓存时**才能扫(上次 aam-parent 能成,仅因显式传了缓存里的真实 sha)。webhook 触发不受影响(payload 自带真实 project_id + sha)。

## 根因

admin 触发缺少 webhook 才有的 GitLab 上下文(project_id / commit sha),却没有在触发时**主动解析**,而是塞了占位值,把"拉不到源码"的失败推迟到扫描中途 abort。属于"用占位值绕过、不在唯一入口补齐契约"的补丁式缺陷。

## 技术实现

- `services/source.py` 新增 `resolve_project(repo_url, ref, *, gitlab_url, access_token, client) -> (project_id, head_sha)`:按 repo_url 推出 namespace 路径 → URL 编码 → `GET /api/v4/projects/{encoded}` 取数字 id;再 `GET .../repository/commits?ref_name={ref}` 取该分支 HEAD sha。**best-effort**:无 token / 查询失败 → 返回 `(None, None)`,绝不抛。附 `_repo_url_to_path` 纯函数。
- `api/routes/admin.py:trigger_scan`:先 `resolve_project`;解析成功 → 用真实 `project_id` + `payload.sha or head_sha`;失败 → 降级 `project_id=0` + `manual-<ts>` 并 `logger.warning`(保留缓存-sha 复用路径 + 避免 dedup 碰撞)。

## 验证方式

```bash
cd backend
pytest app/tests/services/test_source.py   # 17 passed(含 5 个 resolve_project:无 token/成功/404 降级/HEAD 失败保留 id/路径解析)
pytest app/tests/api/test_admin.py         # 29 passed(无 token 时降级路径不触网)
```

> **活体验证待运行**:需容器配 `GITLAB_ACCESS_TOKEN` 且对目标私有仓库有权限。当前容器未配 token → 除已缓存的 aam-parent 外仍拉不到源码(这是凭据问题,非本 bug)。配 token 后手动触发即可解析并拉取。

## 影响范围

- 仅改 admin 手动触发路径;webhook 触发不变。
- 无 DB / schema 变更。
- 有 token 时:手动触发可扫任意声明在 manifest 的服务(不再依赖预缓存)。
