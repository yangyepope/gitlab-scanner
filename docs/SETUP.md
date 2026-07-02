# GitLab 接入使用指南

本指南讲清楚：**怎么让你的 GitLab 把代码变更事件推送到这个扫描器**。

---

## 一、前置条件

完成下面 4 项才能开始接入：

### 1. 一台能让 GitLab 访问到的服务器

GitLab 推 webhook 是**主动 HTTP 调用**——它必须能通过网络访问到扫描器的 URL。

```
开发者          GitLab            扫描器
  |              |                  |
  push          (检测到 push)        |
  ───────────→   ───────────────────→
                  POST /api/webhook
                  http://<scanner-host>/api/webhook
```

**关键：scanner-host 必须是 GitLab 能解析+访问到的地址。** 一般有三种部署位置：

| 位置 | scanner-host 示例 | 适用场景 |
|------|------------------|---------|
| 跟 GitLab 同内网的服务器 | `http://10.0.1.42:8000` | 公司内部 GitLab |
| 容器/K8s 服务 | `http://gitlab-scanner.internal:8000` | 已有容器平台 |
| 公网 + HTTPS | `https://scanner.example.com` | GitLab 在外部，跨网络 |

**测试连通性的简单方法：在 GitLab 服务器上 curl 一下扫描器**：

```bash
# 在 GitLab 服务器或同网络的机器上
curl http://<scanner-host>:8000/healthz
# 应返回：{"status":"ok","services_loaded":N}
```

### 2. GitLab Access Token（出站调用用）

虽然 webhook 是 GitLab 推过来的，但扫描器后续要**拉源码**、**查 MR 详情**，反过来调 GitLab API。需要一个 Token。

**推荐方式：Group Access Token**（参考 ADR-0007）

1. 进入 GitLab → 你的 group（如 `aigs/middleground`）→ **Settings → Access Tokens**
2. 创建 token：
   - **Name**：`scanner-bot`
   - **Role**：**Reporter**（只读权限够用）
   - **Scopes**：勾选 `read_api` 和 `read_repository`
   - **Expiration**：建议 1 年
3. 点 **Create group access token**
4. **页面只显示一次 token 值！立刻复制保存。** 形如 `glpat-xxxxxxxxxxxxxxxxxxxx`

### 3. Webhook Secret（入站校验用）

生成一个随机字符串，用于验证 webhook 来源：

```bash
openssl rand -hex 32
# 输出形如：a3f5b2c8d4e6f7a9b1c2d3e4f5g6h7i8j9k0l1m2n3o4p5q6r7s8t9u0v1w2x3y4
```

保存这个值，待会扫描器和 GitLab 两边都要配。

### 4. 准备好服务清单（manifest.yml）

把你想扫描的服务列在 YAML 里。参考 `examples/manifest.yml`，按你的实际服务改：

```yaml
groups:
  - name: aigs-middleground
    services:
      - name: sts
        repo_url: http://code.paraview.cn/aigs/middleground/sts.git
        ref: main
        language: java
        framework: spring-boot
      # ... 其他服务
```

---

## 二、部署扫描器

### 方式 A：直接跑（适合开发/测试）

```bash
# 1. 拉代码
git clone <scanner-repo-url> gitlab-scanner
cd gitlab-scanner

# 2. 装依赖
cd backend
pip3 install --user --break-system-packages -e ".[test]"

# 3. 准备 manifest（在项目根目录）
cd ..
cp examples/manifest.yml /etc/scanner/manifest.yml
# 编辑改成你的实际服务

# 4. 启动
export WEBHOOK_SECRET="<上一步生成的 secret>"
export GITLAB_ACCESS_TOKEN="<glpat-xxxxxxxxx>"
export MANIFEST_PATH="/etc/scanner/manifest.yml"

cd backend
uvicorn app.main:app --host 0.0.0.0 --port 8000
# 或：python -m app.main
# 或：gitlab-scanner（如果通过 pip install 装的）
```

日志应该看到：

```
INFO app.main — loading manifest from /etc/scanner/manifest.yml
INFO:     Started server process [12345]
INFO:     Uvicorn running on http://0.0.0.0:8000
```

### 方式 B：systemd 服务（生产推荐）

`/etc/systemd/system/gitlab-scanner.service`：

```ini
[Unit]
Description=GitLab Security Scanner
After=network.target

[Service]
Type=simple
User=scanner
WorkingDirectory=/opt/gitlab-scanner/backend
Environment="WEBHOOK_SECRET=<your-secret>"
Environment="GITLAB_ACCESS_TOKEN=<your-token>"
Environment="MANIFEST_PATH=/etc/scanner/manifest.yml"
Environment="HOST=0.0.0.0"
Environment="PORT=8000"
ExecStart=/usr/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable gitlab-scanner
sudo systemctl start gitlab-scanner
sudo journalctl -u gitlab-scanner -f
```

### 方式 C：Docker（容器化）

最简单的方式是用根目录的 `docker-compose.yml`：

```bash
cp .env.example .env
# 编辑 .env，至少设置 WEBHOOK_SECRET 和 GITLAB_ACCESS_TOKEN

docker compose up -d
docker compose logs -f
```

如果只想用 `docker build / run`：

```bash
docker build -t gitlab-scanner ./backend
docker run -d \
  --name gitlab-scanner \
  -p 8000:8000 \
  -e WEBHOOK_SECRET="<your-secret>" \
  -e GITLAB_ACCESS_TOKEN="<your-token>" \
  -e MANIFEST_PATH=/manifest.yml \
  -v $(pwd)/examples/manifest.yml:/manifest.yml:ro \
  gitlab-scanner
```

### 验证部署

```bash
curl http://localhost:8000/healthz
# 期望：{"status":"ok","services_loaded":11}
```

如果 `services_loaded` 数量对，说明 manifest 加载成功。

---

## 三、在 GitLab 上配置 Webhook

**3 种配置位置，选你需要的**：

| 位置 | 范围 | 适合场景 |
|------|------|---------|
| Project Webhook | 单个 project | 试点验证，先接 1 个服务 |
| **Group Webhook**（推荐） | group 下所有 project | **一次配置覆盖整个服务组** |
| System Hook | 整个 GitLab 实例 | GitLab admin，要做自动发现 |

### 推荐：Group Webhook 配置步骤

1. 进入 GitLab → group（如 `aigs/middleground`）→ **Settings → Webhooks**
2. 点 **Add new webhook**
3. 填配置：

```
URL:           http://<scanner-host>:8000/api/webhook
Secret token:  <第 1 步生成的 WEBHOOK_SECRET>

Trigger events（重要！只勾这两个）：
  ☑ Push events                
     ☑ Wildcard pattern: 留空（所有分支）或填 main 等
  ☑ Merge request events
  
其他事件全不勾（issue / pipeline / comment 等扫描器不关心）

SSL verification:
  - 用 HTTP（内网）：关闭 "Enable SSL verification"
  - 用 HTTPS：开启

⚠️ 不要勾 Confidential issues/Note events 等
```

4. 拉到底部点 **Add webhook**
5. 创建后会看到列表里的 webhook，点 **Test → Push events**
6. 弹出框应显示 **HTTP 200 OK**

> 如果点 Test 返回 HTTP 403 → 检查 Secret token 是否两边一致  
> 如果返回 connection refused / timeout → 检查网络可达性

### 单 Project Webhook（试点验证用）

如果只想先接 1 个 project 试试：

1. 进入某个 project → **Settings → Webhooks**
2. 配置同上

### System Hook（GitLab admin 才有）

如果你是 GitLab admin，想做"新增 project 自动检测"：

1. 进入 GitLab Admin → **Admin Area → System Hooks**
2. 配置类似，但**Trigger 事件多了**：
   ```
   ☑ Push events
   ☑ Merge request events
   ☑ Project events       ← 自动检测新增 project
   ```

---

## 四、配置服务清单（manifest.yml）

这是扫描器内部的"地图"——告诉它哪些 repo 算同一个服务组，每个服务长什么样。

### 最小配置（每个服务一个 git repo）

```yaml
groups:
  - name: my-group
    services:
      - name: my-service
        repo_url: http://code.paraview.cn/group/my-service.git
```

### 完整字段

```yaml
groups:
  - name: aigs-middleground            # 服务组名（随意起）
    services:
      - name: sts                       # 服务名（你识别用的）
        repo_url: http://code.paraview.cn/aigs/middleground/sts.git
        ref: main                       # 默认分支
        path_in_repo: .                 # 多 repo 模式：根目录
        language: java                  # 主语言
        framework: spring-boot          # 主框架
        service_type: service           # service | library
        internal_url: http://sts-svc    # 内部访问 URL（跨服务追踪用）
```

### Monorepo 模式

如果**一个 git repo 里装了多个服务**：

```yaml
groups:
  - name: my-monorepo
    services:
      - name: svc-a
        repo_url: http://gitlab.com/company/mono.git
        path_in_repo: services/a       # ← 关键：子目录
        language: java

      - name: svc-b
        repo_url: http://gitlab.com/company/mono.git   # 同一 repo
        path_in_repo: services/b       # 不同子目录
        language: go

      - name: shared
        repo_url: http://gitlab.com/company/mono.git
        path_in_repo: shared
        service_type: library          # 标记为库，不暴露接口
```

### 混合模式

```yaml
groups:
  - name: hybrid
    services:
      # monorepo 里两个服务
      - name: svc-a
        repo_url: http://gitlab.com/company/mono.git
        path_in_repo: services/a

      - name: svc-b
        repo_url: http://gitlab.com/company/mono.git
        path_in_repo: services/b

      # 独立 repo 的服务
      - name: standalone
        repo_url: http://gitlab.com/company/standalone.git
        path_in_repo: .
```

### 加载新清单

清单是启动时加载的。改了 YAML 要重启服务才生效：

```bash
sudo systemctl restart gitlab-scanner
# 或
# docker restart gitlab-scanner
```

---

## 五、验证连通性

### 第 1 关：扫描器能起来

```bash
curl http://<scanner-host>:8000/healthz
# 期望返回：{"status":"ok","services_loaded":N}
# N 是你 manifest 里的服务数
```

### 第 2 关：GitLab 能调到扫描器

在 GitLab 的 Webhook 页面点 **Test → Push events**：

- HTTP 200 → 通了
- HTTP 403 → Secret 不匹配
- HTTP 4xx/5xx → 看扫描器日志找原因
- timeout → 网络不通

### 第 3 关：真实 push 触发扫描

在某个 project 的某个分支真的推一个 commit：

```bash
git commit --allow-empty -m "test scanner"
git push
```

扫描器日志应该看到：

```
INFO scanner.app — webhook accepted: service=sts task=xxx status=queued files=N
INFO scanner.app — MOCK SCAN — service=sts ref=main sha=xxxxxxxx files=N
```

如果是 monorepo，应该看到多条 MOCK SCAN（每个被波及的服务一条）。

### 第 4 关：检查 dedup 和 supersession

```bash
# 同一 commit 推两次（GitLab 会推两次 webhook）
git push --force

# 扫描器日志看到：
#   第一次：service=xxx status=queued
#   第二次：service change deduped: xxx@<sha>
```

---

## 六、常见问题排查

### Q：扫描器返回 403

**原因：** `X-Gitlab-Token` 不匹配。  
**排查：**
- 扫描器启动时的 `WEBHOOK_SECRET` 环境变量
- GitLab webhook 配置里的 **Secret Token** 字段
- 两个值必须**完全一致**（注意空格和引号）

```bash
# 在扫描器上确认环境变量
sudo systemctl show gitlab-scanner | grep WEBHOOK_SECRET
```

### Q：GitLab 显示 "Hook execution failed: Couldn't connect to server"

**原因：** GitLab 访问不到扫描器。  
**排查：**
```bash
# 在 GitLab 服务器上跑
curl http://<scanner-host>:8000/healthz

# 如果不通：
# - 防火墙是否放行 8000 端口
# - 扫描器 HOST 是否绑到 0.0.0.0（不是 127.0.0.1）
# - DNS 解析是否正确
```

### Q：webhook 收到了，但返回 `"status":"ignored","reason":"repo http://... not in manifest"`

**原因：** GitLab 推过来的 `repo_url` 不在 manifest 里。  
**排查：**
- 看扫描器日志中的实际 `repo_url`（可能 GitLab 用了不同的 URL 形式）
- 对照 manifest 里 `repo_url` 字段，**必须完全一致**（http/https、端口、`.git` 后缀都要一致）

### Q：webhook 收到了，但返回 `"status":"deferred"`

**原因：** MR 事件需要"enrichment"才能确定改动的文件（这一步还没实现）。  
**临时方案：** 不影响 push 事件的处理，只是 MR 事件先跳过。

### Q：日志里全是 MOCK SCAN，没有真扫描

**原因：** 现在内置的是 mock scanner，只打 log。**真实扫描还没接上**。  
**后续步骤：** 实现拉源码 + Semgrep/CodeQL + AI 后处理。

### Q：怎么知道扫描器收到了多少 webhook？

直接看日志：

```bash
sudo journalctl -u gitlab-scanner -f | grep "webhook accepted"
# 或
docker logs -f gitlab-scanner | grep "webhook accepted"
```

---

## 七、安全注意事项

1. **WEBHOOK_SECRET 必须设置**——线上千万别留空
2. **GITLAB_ACCESS_TOKEN 只读权限**——给 `Reporter` role + `read_api` + `read_repository`，不要给写权限
3. **Token 不要进代码**——只走环境变量 / secrets manager
4. **HTTPS 推荐**——跨网络部署一定要 TLS
5. **Token 过期监控**——设置 1 年过期，到期前换新

---

## 八、最小化端到端清单（5 分钟版本）

按这个顺序做完 = 跑通：

```bash
# 1. 生成 secret
SECRET=$(openssl rand -hex 32)
echo "保存这个: $SECRET"

# 2. 起扫描器
cd backend
WEBHOOK_SECRET=$SECRET MANIFEST_PATH=../examples/manifest.yml \
    uvicorn app.main:app --host 0.0.0.0 --port 8000 &

# 3. 验证起来了
curl http://localhost:8000/healthz

# 4. 模拟 GitLab 推 webhook（验证业务正常）
curl -X POST http://localhost:8000/api/webhook \
  -H "X-Gitlab-Token: $SECRET" \
  -H "Content-Type: application/json" \
  -d '{
    "object_kind":"push",
    "before":"abc","after":"def123",
    "ref":"refs/heads/main",
    "user_username":"test",
    "project":{"id":15,"git_http_url":"http://code.paraview.cn/aigs/middleground/sts.git"},
    "commits":[{"id":"def","added":["src/X.java"],"modified":[],"removed":[]}]
  }'

# 期望：{"status":"accepted","services_affected":1,...}
# 看日志应该有 MOCK SCAN

# 5. 去 GitLab 配 webhook（按本文第三节）
#    URL: http://<scanner-host>:8000/api/webhook
#    Secret: $SECRET
#    Events: Push + Merge Request

# 6. 推一个真 commit 验证
git commit --allow-empty -m "scanner test"
git push
```

完成。

---

## 九、下一步

```
✓ 第 1-4 步实现完成（webhook 接入 / 解析 / 服务映射 / 调度）
⬜ 第 5 步：拉源码（按 ServiceChange 拉 GitLab 上对应代码到本地）
⬜ 第 6 步：跑扫描（接 Semgrep + CodeQL + AI 业务规则补扫）
⬜ 第 7 步：AI 后处理（去重 / 误报过滤 / 攻击链 / 修复建议）
⬜ 第 8 步：报告输出（推流量平台 / 存数据库 / 通知）
```
