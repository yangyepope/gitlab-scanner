"""Tests for Flask extractor — regex-based route discovery + Blueprint prefix."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.services.extractors import FlaskExtractor


def _write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


# ── framework guard ────────────────────────────────────────────────


def test_skips_files_not_importing_flask(tmp_path: Path) -> None:
    _write(tmp_path, "no_import.py", '''
@app.route("/x")
def handler(): pass
''')
    assert FlaskExtractor().extract(tmp_path) == []


# ── @app.route ─────────────────────────────────────────────────────


def test_route_default_method_is_get(tmp_path: Path) -> None:
    _write(tmp_path, "app.py", '''
from flask import Flask
app = Flask(__name__)

@app.route("/users")
def list_users():
    """List."""
    pass
''')
    [item] = FlaskExtractor().extract(tmp_path)
    assert item.http_method == "GET"
    assert item.path == "/users"
    assert item.description == "List."


def test_route_explicit_methods(tmp_path: Path) -> None:
    _write(tmp_path, "app.py", '''
from flask import Flask
app = Flask(__name__)

@app.route("/users", methods=["GET", "POST"])
def list_users(): pass
''')
    items = FlaskExtractor().extract(tmp_path)
    methods = sorted(i.http_method for i in items)
    assert methods == ["GET", "POST"]


# ── @app.get / shortcut (Flask 2.0+) ───────────────────────────────


def test_shortcut_decorators(tmp_path: Path) -> None:
    _write(tmp_path, "app.py", '''
from flask import Flask
app = Flask(__name__)

@app.get("/g")
def g(): pass

@app.post("/p")
def p(): pass
''')
    items = FlaskExtractor().extract(tmp_path)
    methods = sorted((i.http_method, i.path) for i in items)
    assert methods == [("GET", "/g"), ("POST", "/p")]


# ── Blueprint prefix ───────────────────────────────────────────────


def test_blueprint_url_prefix(tmp_path: Path) -> None:
    _write(tmp_path, "bp.py", '''
from flask import Blueprint
bp = Blueprint("u", __name__, url_prefix="/v1")

@bp.route("/users")
def list_users(): pass
''')
    [item] = FlaskExtractor().extract(tmp_path)
    assert item.path == "/v1/users"


def test_register_blueprint_url_prefix_stacks(tmp_path: Path) -> None:
    _write(tmp_path, "main.py", '''
from flask import Flask, Blueprint
app = Flask(__name__)
bp = Blueprint("u", __name__, url_prefix="/v1")
app.register_blueprint(bp, url_prefix="/api")

@bp.route("/users")
def list_users(): pass
''')
    [item] = FlaskExtractor().extract(tmp_path)
    assert item.path == "/api/v1/users"


# ── test path skipping ─────────────────────────────────────────────


def test_skips_test_paths(tmp_path: Path) -> None:
    _write(tmp_path, "tests/test_app.py", '''
from flask import Flask
app = Flask(__name__)
@app.route("/x")
def x(): pass
''')
    assert FlaskExtractor().extract(tmp_path) == []


# ── docstring extraction ───────────────────────────────────────────


def test_first_paragraph_docstring(tmp_path: Path) -> None:
    _write(tmp_path, "d.py", '''
from flask import Flask
app = Flask(__name__)

@app.route("/x")
def x():
    """Summary line.

    Long detailed explanation here.
    """
    return "hi"
''')
    [item] = FlaskExtractor().extract(tmp_path)
    assert item.description == "Summary line."


# ── line number ────────────────────────────────────────────────────


def test_line_number(tmp_path: Path) -> None:
    _write(tmp_path, "app.py", '''
from flask import Flask
app = Flask(__name__)

@app.route("/x")
def x(): pass
''')
    [item] = FlaskExtractor().extract(tmp_path)
    assert item.line_number == 5


# ── stacked decorators ─────────────────────────────────────────────


def test_stacked_decorators(tmp_path: Path) -> None:
    _write(tmp_path, "s.py", '''
from flask import Flask
from auth import requires_login
app = Flask(__name__)

@app.route("/x")
@requires_login
def x(): pass
''')
    [item] = FlaskExtractor().extract(tmp_path)
    assert item.handler_method == "x"
