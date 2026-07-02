# GitLab Security Scanner

API-centric security scanner that receives GitLab webhooks, identifies the
affected services in your service group, and runs SAST scans per-service.

Built around the [fastapi/full-stack-fastapi-template](https://github.com/fastapi/full-stack-fastapi-template) convention.

---

## Project structure

```
gitlab-scanner/
├── backend/                ← FastAPI service (Python)
│   ├── app/
│   │   ├── api/            HTTP routes + deps
│   │   ├── core/           Settings + logging
│   │   ├── models/         Pydantic data models
│   │   ├── services/       Business logic (parser, mapper, coordinator, ...)
│   │   └── tests/          pytest suite
│   ├── pyproject.toml
│   ├── Dockerfile
│   └── README.md
├── docs/                   ← Architecture decisions, setup guide
│   ├── SETUP.md            👈 start here for GitLab integration
│   ├── adr/                Architecture Decision Records (0001-0008)
│   └── architecture/       Diagrams (Mermaid)
├── data/                   ← Rule databases (master_rules.json, ...)
├── examples/
│   └── manifest.yml        ← Sample service group manifest
├── scripts/
│   └── dev_curl.sh         Local end-to-end curl tests
├── .env.example
├── docker-compose.yml
└── README.md               ← you are here
```

---

## Quick start

### Option A: Docker Compose (recommended)

```bash
cp .env.example .env
# Edit .env: set WEBHOOK_SECRET (generate via `openssl rand -hex 32`)
docker compose up -d
curl http://localhost:8000/healthz
```

### Option B: Local Python

```bash
cp .env.example .env
cd backend
pip install -e ".[test]"

# Install the OSS scanner tools (Trivy, Trufflehog, CodeQL, SpotBugs,
# Find-Sec-Bugs). One-time per machine. Needs ~2 GB disk + outbound
# HTTPS to GitHub releases. Override SCANNER_TOOLS_DIR to install
# elsewhere than /opt/scanner-tools.
../bin/install-tools.sh
source ../bin/env.sh

uvicorn app.main:app --reload
```

Each engine has an `*_OPTIONAL=true` flag (default), so a missing
binary degrades to a `skipped` engine rather than aborting the scan.
You can run the scanner without `install-tools.sh` — you'll just have
Semgrep + AI + extractors active.

Then in another terminal:

```bash
curl http://localhost:8000/healthz
# {"status":"ok","services_loaded":11}
```

### Run tests

```bash
cd backend
pytest
```

---

## Next steps

| What | Where |
|------|-------|
| **Phase 1 完成度快照** | [docs/STATUS.md](docs/STATUS.md) |
| 术语 / 概念定义 | [CONTEXT.md](CONTEXT.md) |
| 配置 GitLab webhook 接入工具 | [docs/SETUP.md](docs/SETUP.md) |
| **架构图 + 流程图（drawio）** | [docs/architecture/diagrams.drawio](docs/architecture/diagrams.drawio) |
| 扫描器自身架构图（Mermaid 版） | [docs/architecture/01-scanner-architecture.md](docs/architecture/01-scanner-architecture.md) |
| 目标系统拓扑（三种布局，Mermaid 版） | [docs/architecture/02-target-system-topology.md](docs/architecture/02-target-system-topology.md) |
| 运行时详细流程图（8 个场景，Mermaid 版）| [docs/architecture/03-runtime-flows.md](docs/architecture/03-runtime-flows.md) |
| 设计决策记录 | [docs/adr/](docs/adr/) |
| 服务组清单示例 | [examples/manifest.yml](examples/manifest.yml) |
| 本地 curl 端到端测试 | `bash scripts/dev_curl.sh` |

---

## Operational jobs

| Job | What | Schedule |
|---|---|---|
| `nvd-sync` (compose service) | Refreshes the NVD CVE database (`dependency-check --updateonly`) into the shared `dc-data` volume. Scans always run `--noupdate` so they never block on NIST API timeouts. | every 24h, infinite loop |

The job touches `/var/cache/dependency-check/.last-sync` after every successful run. Monitor that file's mtime — anything > 36h old means NVD sync is failing.

  - `scripts/sync_nvd.py` runs the sync once with retries + exponential backoff. The compose sidecar wraps it in a sleep loop; you can run it standalone from cron or a Kubernetes CronJob — see the docstring for examples.

  - First sync (cold cache) is ~10 minutes with a `DEPENDENCY_CHECK_NVD_API_KEY`, ~4 hours without one.

---

## Implementation status

| Phase | Status | Notes |
|-------|--------|-------|
| 1. Webhook reception + token validation + ACK | ✅ | `app/api/routes/webhook.py` |
| 2. Parse GitLab payload → ChangeEvent | ✅ | `app/services/parser.py` |
| 3. Map ChangeEvent → ServiceChange[] | ✅ | `app/services/mapper.py` — covers multi-repo / monorepo / hybrid |
| 4. Coordinator (dedup + supersession) | ✅ | `app/services/coordinator.py` |
| 5. Pull source code per service | ⬜ | Not yet implemented |
| 6. Run scan engines (Semgrep + CodeQL) | ⬜ | Not yet implemented |
| 7. AI post-processing | ⬜ | Not yet implemented |
| 8. Report output | ⬜ | Not yet implemented |

Currently runs a **mock scanner** that just logs the ServiceChange.

---

## License

(TBD)
