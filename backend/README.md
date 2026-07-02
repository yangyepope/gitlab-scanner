# Backend (Python / FastAPI)

```
app/
├── main.py              FastAPI app factory + uvicorn entry
├── api/
│   ├── deps.py          Shared FastAPI dependencies
│   ├── main.py          api_router aggregator
│   └── routes/          One file per route group
├── core/
│   ├── config.py        Settings (pydantic-settings)
│   └── logging.py
├── models/              Pydantic data models
├── services/            Business logic (parser, mapper, coordinator, ...)
└── tests/
    ├── api/             Tests for HTTP routes (TestClient)
    └── services/        Unit tests for business modules
```

## Run locally

```bash
cd backend
pip install -e ".[test]"
cp ../.env.example .env  # then edit
uvicorn app.main:app --reload
```

## Run tests

```bash
cd backend
pytest
```

## Convention

- Following [fastapi/full-stack-fastapi-template](https://github.com/fastapi/full-stack-fastapi-template):
  - One global `settings` singleton in `app.core.config`
  - FastAPI deps are tiny accessors over `request.app.state`
  - All routes mounted under `/api` (also a root-level `/healthz` for liveness)
  - App factory `create_app(...)` lets tests inject mocks
