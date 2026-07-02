#!/usr/bin/env bash
# 本地手动验证 webhook handler 的 curl 脚本
# 使用前先在另一个终端启动服务：
#   cd backend && WEBHOOK_SECRET=test-secret-123 \
#       MANIFEST_PATH=../examples/manifest.yml \
#       uvicorn app.main:app --host 0.0.0.0 --port 8000
#
# 然后跑这个脚本验证：
#   bash scripts/dev_curl.sh

set -e

HOST="${HOST:-http://localhost:8000}"
SECRET="${WEBHOOK_SECRET:-test-secret-123}"

echo "=== 1. /healthz ==="
curl -s "$HOST/healthz"
echo

echo
echo "=== 2. push event (合法 token) ==="
curl -s -X POST "$HOST/api/webhook" \
  -H "Content-Type: application/json" \
  -H "X-Gitlab-Token: $SECRET" \
  -d @- <<'EOF'
{
  "object_kind": "push",
  "before": "abc1234567890abcdef1234567890abcdef12345",
  "after":  "def5678901234567890abcdef1234567890abcde",
  "ref":    "refs/heads/feature/login",
  "user_username": "mchen",
  "user_name": "Mike Chen",
  "project": {
    "id": 15,
    "git_http_url": "http://code.paraview.cn/aigs/middleground/sts.git"
  },
  "commits": [
    {
      "id": "def5678901234567890abcdef1234567890abcde",
      "added":    ["src/Login.java"],
      "modified": ["src/User.java"],
      "removed":  []
    }
  ]
}
EOF
echo

echo
echo "=== 3. MR open event ==="
curl -s -X POST "$HOST/api/webhook" \
  -H "Content-Type: application/json" \
  -H "X-Gitlab-Token: $SECRET" \
  -d @- <<'EOF'
{
  "object_kind": "merge_request",
  "user": { "username": "mchen", "name": "Mike Chen" },
  "project": {
    "id": 15,
    "git_http_url": "http://code.paraview.cn/aigs/middleground/sts.git"
  },
  "object_attributes": {
    "iid": 42,
    "source_branch": "feature/login",
    "target_branch": "main",
    "action": "open",
    "state": "opened",
    "last_commit": { "id": "fff1234567890abcdef1234567890abcdef12345" }
  }
}
EOF
echo

echo
echo "=== 4. 非法 token（应返回 403） ==="
curl -s -o /dev/null -w "HTTP %{http_code}\n" -X POST "$HOST/api/webhook" \
  -H "Content-Type: application/json" \
  -H "X-Gitlab-Token: WRONG" \
  -d '{"object_kind":"push"}'

echo
echo "=== 5. 不支持的事件类型（应返回 200 + ignored） ==="
curl -s -X POST "$HOST/api/webhook" \
  -H "Content-Type: application/json" \
  -H "X-Gitlab-Token: $SECRET" \
  -d '{"object_kind":"issue"}'
echo

echo
echo "=== 完成。看服务端日志：MOCK SCAN 应该打印了 push 和 MR 两条 ==="
