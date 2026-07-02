"""Tests for FastAPI extractor — regex-based route discovery + prefix joining."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.services.extractors import FastApiExtractor


def _write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


# ── framework guard ────────────────────────────────────────────────


def test_skips_files_not_importing_fastapi(tmp_path: Path) -> None:
    _write(tmp_path, "no_import.py", '''
@some_router.get("/x")
def handler(): pass
''')
    assert FastApiExtractor().extract(tmp_path) == []


# ── basic routes ───────────────────────────────────────────────────


def test_simple_get_post(tmp_path: Path) -> None:
    _write(tmp_path, "app.py", '''
from fastapi import FastAPI
app = FastAPI()

@app.get("/users")
def list_users():
    """List all users."""
    pass

@app.post("/users")
def create_user():
    pass
''')
    items = FastApiExtractor().extract(tmp_path)
    by_method = {i.http_method: i for i in items}
    assert sorted(by_method) == ["GET", "POST"]
    assert by_method["GET"].path == "/users"
    assert by_method["GET"].handler_method == "list_users"
    assert by_method["GET"].description == "List all users."
    assert by_method["POST"].path == "/users"


def test_all_http_methods(tmp_path: Path) -> None:
    _write(tmp_path, "all.py", '''
from fastapi import FastAPI
app = FastAPI()

@app.get("/g")
def g(): pass
@app.post("/p")
def p(): pass
@app.put("/u")
def u(): pass
@app.delete("/d")
def d(): pass
@app.patch("/pa")
def pa(): pass
@app.options("/o")
def o(): pass
@app.head("/h")
def h(): pass
''')
    methods = {i.http_method for i in FastApiExtractor().extract(tmp_path)}
    assert methods == {"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"}


# ── APIRouter prefix ───────────────────────────────────────────────


def test_apirouter_prefix_applied(tmp_path: Path) -> None:
    _write(tmp_path, "routes.py", '''
from fastapi import APIRouter
router = APIRouter(prefix="/v1")

@router.get("/users")
def list_users(): pass
''')
    [item] = FastApiExtractor().extract(tmp_path)
    assert item.path == "/v1/users"


def test_include_router_prefix_stacks(tmp_path: Path) -> None:
    _write(tmp_path, "main.py", '''
from fastapi import FastAPI, APIRouter
app = FastAPI()
router = APIRouter(prefix="/v1")
app.include_router(router, prefix="/api")

@router.get("/users")
def list_users(): pass
''')
    [item] = FastApiExtractor().extract(tmp_path)
    assert item.path == "/api/v1/users"


# ── api_route (multi-method) ───────────────────────────────────────


def test_api_route_multiple_methods(tmp_path: Path) -> None:
    _write(tmp_path, "multi.py", '''
from fastapi import FastAPI
app = FastAPI()

@app.api_route("/x", methods=["GET", "POST"])
def handler(): pass
''')
    items = FastApiExtractor().extract(tmp_path)
    methods = sorted(i.http_method for i in items)
    assert methods == ["GET", "POST"]
    for i in items:
        assert i.path == "/x"


# ── test path skipping ─────────────────────────────────────────────


def test_skips_test_directories(tmp_path: Path) -> None:
    _write(tmp_path, "tests/test_app.py", '''
from fastapi import FastAPI
app = FastAPI()
@app.get("/should-not-be-extracted")
def x(): pass
''')
    assert FastApiExtractor().extract(tmp_path) == []


def test_skips_test_filename_prefix(tmp_path: Path) -> None:
    _write(tmp_path, "test_app.py", '''
from fastapi import FastAPI
app = FastAPI()
@app.get("/x")
def x(): pass
''')
    assert FastApiExtractor().extract(tmp_path) == []


# ── docstring extraction ───────────────────────────────────────────


def test_docstring_first_paragraph_only(tmp_path: Path) -> None:
    _write(tmp_path, "doc.py", '''
from fastapi import FastAPI
app = FastAPI()

@app.get("/x")
def x():
    """First line.

    Second paragraph after blank line — should be dropped.
    """
    pass
''')
    [item] = FastApiExtractor().extract(tmp_path)
    assert item.description == "First line."


def test_handles_no_docstring(tmp_path: Path) -> None:
    _write(tmp_path, "nodoc.py", '''
from fastapi import FastAPI
app = FastAPI()
@app.get("/x")
def x():
    return 1
''')
    [item] = FastApiExtractor().extract(tmp_path)
    assert item.description is None


# ── async handlers ─────────────────────────────────────────────────


def test_async_handler_picked_up(tmp_path: Path) -> None:
    _write(tmp_path, "asy.py", '''
from fastapi import FastAPI
app = FastAPI()

@app.get("/x")
async def x():
    return 1
''')
    [item] = FastApiExtractor().extract(tmp_path)
    assert item.handler_method == "x"


# ── stacked decorators ─────────────────────────────────────────────


def test_handler_through_stacked_decorators(tmp_path: Path) -> None:
    _write(tmp_path, "stk.py", '''
from fastapi import FastAPI, Depends
app = FastAPI()

@app.get("/x")
@some_decorator
def list_things():
    pass
''')
    [item] = FastApiExtractor().extract(tmp_path)
    assert item.handler_method == "list_things"


# ── file_path + line_number ────────────────────────────────────────


def test_line_number_and_file_path(tmp_path: Path) -> None:
    _write(tmp_path, "pkg/api.py", '''
from fastapi import FastAPI
app = FastAPI()

@app.get("/x")
def x(): pass
''')
    [item] = FastApiExtractor().extract(tmp_path)
    assert item.file_path == "pkg/api.py"
    # `@app.get` is on line 5 (1-indexed).
    assert item.line_number == 5
