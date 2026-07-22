# DAST 控制台对接契约(前端 API)

> 本仓库是 API 平台,不含前端。此文档给控制台(Agent Space / 独立前端仓库)对接 DAST 用。
> 关联:[docs/features/dast-target-scope.md](../features/dast-target-scope.md)、FEAT-033~037。
> 所有端点前缀 `/api/admin`,鉴权 header `X-Admin-Token: <SCANNER_ADMIN_TOKEN>`。

## 0. 前置:DAST 授权(必须先配)

DAST 是**主动攻击**,默认全关。一个服务能被 DAST 扫,需三个条件同时满足(后端 `resolve_dast_target` 校验):

1. 项目 `DAST_ENABLED=true`(每项目可覆盖,见 §4)
2. 服务填了 `dast_target_url`(见 §3)
3. 该 URL 的 host 命中项目 `DAST_SCOPE_ALLOWLIST`

任一不满足 → 触发扫描仍返回 accepted,但落一条 `status=skipped` 的记录带 `skip_reason`(见 §2 状态语义)。前端应据此提示用户"未授权/缺靶子/host 不在白名单"。

## 1. 触发 DAST 扫描

```
POST /api/admin/services/{name}/dast-scan?project={project}
```

- `project` 可选:服务名跨项目唯一时可省;不唯一会返回 400(提示带 `?project=`)。
- 立即返回(后台异步跑,nuclei/ZAP/sqlmap 可能数十分钟)。前端轮询 §2 看进度。

**响应 200**:
```json
{ "service": "svc-a", "project": "proj-x", "accepted": true }
```
**错误**:401 无 token / 404 服务不存在 / 400 服务名跨项目歧义。

## 2. DAST 扫描历史

```
GET /api/admin/services/{name}/dast-runs?project={project}&limit=20
```

**响应 200**:
```json
{
  "total": 2,
  "items": [
    {
      "id": 12,
      "project": "proj-x",
      "service_name": "svc-a",
      "target_url": "http://svc-a.staging.internal",
      "status": "completed",
      "skip_reason": null,
      "engines": [
        {"engine": "nuclei", "status": "ok", "findings": 3, "elapsed_seconds": 42.1, "message": ""},
        {"engine": "zap", "status": "ok", "findings": 1, "elapsed_seconds": 610.4, "message": ""},
        {"engine": "sqlmap", "status": "skipped", "findings": 0, "elapsed_seconds": 0.0, "message": "binary 'sqlmap' not found"}
      ],
      "findings_total": 4,
      "triggered_by": "admin",
      "started_at": "2026-07-16T13:02:11",
      "finished_at": "2026-07-16T13:12:55"
    }
  ]
}
```

**`status` 语义(顶层 run)**:
| status | 含义 | 前端展示 |
|--------|------|----------|
| `running` | 后台跑中 | 转圈 + 轮询 |
| `completed` | 跑完(含个别引擎失败,失败隔离)| ✓ + findings_total |
| `failed` | 编排级异常(罕见)| ✗ |
| `skipped` | 未获授权,**未发包** | ⚠ 显示 `skip_reason` |

**`skip_reason` 取值**(status=skipped 时):`project_disabled` / `service_not_found` / `no_target_url` / `bad_target_url` / `host_not_allowed`。

**`engines[].status`(逐引擎)**:`ok` / `skipped`(缺二进制/docker)/ `timeout` / `engine_error`。`message` 给失败原因。

轮询建议:run 在 `running` 时每 5-10s 拉一次;终态(completed/failed/skipped)停止。

## 3. 配 DAST 靶子 URL(服务字段)

`dast_target_url` 是 `services` 表字段,走既有服务 CRUD:

```
POST /api/admin/projects/{key}/services        # 建服务时带 dast_target_url
PATCH /api/admin/projects/{key}/services/{name} # 改:{"dast_target_url": "http://..."}
GET  /api/admin/projects/{key}/services         # 列表项含 dast_target_url
```

## 4. 每项目 DAST 授权开关

走既有每项目配置(FEAT-027):

```
GET /api/admin/projects/{key}/config    # 列可覆盖键(含 DAST_ENABLED / DAST_SCOPE_ALLOWLIST)
PUT /api/admin/projects/{key}/config    # {"key":"DAST_ENABLED","value":true}
                                         # {"key":"DAST_SCOPE_ALLOWLIST","value":["*.staging.internal"]}
```

`DAST_SCOPE_ALLOWLIST` 条目:精确 host 或单个前导通配 `*.suffix`(匹配子域不含 apex)。

## 5. 查 DAST findings

DAST 结果进统一 findings 表,按引擎过滤:

```
GET /api/admin/findings?engine=nuclei   # 或 engine=zap / engine=sqlmap
GET /api/admin/findings?project={key}
```

DAST finding 的 `file_path` 存的是命中 URL(非源码路径),`cwe_id`/`cve_id` 供互证。

## 建议的前端最小面板

1. 服务详情页加「DAST」区:靶子 URL 编辑 + 授权状态(项目开关/allowlist 命中提示)。
2. 「发起 DAST 扫描」按钮 → POST → 轮询 dast-runs → 展示逐引擎进度条 + findings_total。
3. skipped 行醒目提示 `skip_reason`(引导去配授权),不要当成"扫过没结果"。
