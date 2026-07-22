#!/usr/bin/env bash
# DAST 端到端 smoke 测试 —— 把 DAST 收口验证清单变成一条命令。
#
# 前提:
#   1. 服务已起(docker compose up -d scanner,或本地 uvicorn),/healthz OK
#   2. 已有一个可达的靶子 URL(--target),且其 host 你有权测试
#
# 用法:
#   SCANNER_ADMIN_TOKEN=xxx \
#   bash scripts/dev_dast_smoke.sh \
#       --service <service-name> --project <project> \
#       --target http://staging.acme.internal:8080
#
# 脚本会:
#   1. 探活 /healthz
#   2. 给服务写 dast_target_url
#   3. 打开该项目 DAST_ENABLED + 把靶子 host 加进 DAST_SCOPE_ALLOWLIST
#   4. 触发 DAST 扫描
#   5. 轮询 dast-runs 到终态,打印逐引擎结果
#   6. 拉该服务的 DAST findings(nuclei/zap/sqlmap)
#
# 只读环境变量,不写死任何配置。DAST 是主动扫描:只对你在 --target 明确
# 给出、且有授权的靶子发包。

set -euo pipefail

HOST="${HOST:-http://localhost:8000}"
TOKEN="${SCANNER_ADMIN_TOKEN:-}"
SERVICE="" ; PROJECT="" ; TARGET="" ; POLL_INTERVAL="${POLL_INTERVAL:-10}"
POLL_MAX="${POLL_MAX:-180}"   # 轮询上限次数(×interval);默认 30min

while [ $# -gt 0 ]; do
  case "$1" in
    --service) SERVICE="$2"; shift 2 ;;
    --project) PROJECT="$2"; shift 2 ;;
    --target)  TARGET="$2";  shift 2 ;;
    --host)    HOST="$2";    shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$TOKEN" ]; then
  echo "ERROR: set SCANNER_ADMIN_TOKEN" >&2; exit 2
fi
if [ -z "$SERVICE" ] || [ -z "$PROJECT" ] || [ -z "$TARGET" ]; then
  echo "ERROR: --service, --project and --target are required" >&2; exit 2
fi

# 从 target URL 解析 host(用于 allowlist)。去掉 scheme、path、port。
TARGET_HOST=$(printf '%s' "$TARGET" | sed -E 's#^[a-zA-Z]+://##; s#/.*$##; s#:.*$##')

AUTH=(-H "X-Admin-Token: $TOKEN")
JSON=(-H "Content-Type: application/json")

echo "=== 0. healthz ==="
curl -fsS "$HOST/healthz"; echo

echo "=== 1. set dast_target_url on service ==="
curl -fsS -X PUT "$HOST/api/admin/projects/$PROJECT/services/$SERVICE" \
  "${AUTH[@]}" "${JSON[@]}" \
  -d "{\"dast_target_url\": \"$TARGET\"}"; echo

echo "=== 2. enable DAST for project + allowlist target host ($TARGET_HOST) ==="
curl -fsS -X PUT "$HOST/api/admin/projects/$PROJECT/config" \
  "${AUTH[@]}" "${JSON[@]}" \
  -d "{\"updates\": {\"DAST_ENABLED\": true, \"DAST_SCOPE_ALLOWLIST\": [\"$TARGET_HOST\"]}}"; echo

echo "=== 3. trigger DAST scan ==="
curl -fsS -X POST "$HOST/api/admin/services/$SERVICE/dast-scan?project=$PROJECT" \
  "${AUTH[@]}"; echo

echo "=== 4. poll dast-runs until terminal ==="
i=0
while :; do
  i=$((i + 1))
  RESP=$(curl -fsS "$HOST/api/admin/services/$SERVICE/dast-runs?project=$PROJECT&limit=1" "${AUTH[@]}")
  STATUS=$(printf '%s' "$RESP" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["items"][0]["status"] if d["items"] else "none")')
  echo "  [$i] status=$STATUS"
  case "$STATUS" in
    completed|failed|skipped)
      echo "=== latest dast-run ==="
      printf '%s' "$RESP" | python3 -m json.tool
      break ;;
    none)
      echo "  no run yet…" ;;
  esac
  if [ "$i" -ge "$POLL_MAX" ]; then
    echo "ERROR: still running after $((POLL_MAX * POLL_INTERVAL))s" >&2; exit 1
  fi
  sleep "$POLL_INTERVAL"
done

echo "=== 5. DAST findings for this service ==="
for eng in nuclei zap sqlmap; do
  echo "--- engine=$eng ---"
  curl -fsS "$HOST/api/admin/findings?project=$PROJECT&engine=$eng&service=$SERVICE&limit=20" \
    "${AUTH[@]}" | python3 -m json.tool || true
done

echo
echo "✓ DAST smoke done. If status=skipped, check skip_reason above"
echo "  (project_disabled / no_target_url / host_not_allowed / ...)."
