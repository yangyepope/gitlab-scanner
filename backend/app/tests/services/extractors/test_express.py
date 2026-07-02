"""Tests for Express (JS/TS) extractor."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.services.extractors import ExpressExtractor


def _write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


# ── framework guard ────────────────────────────────────────────────


def test_skips_files_not_importing_express(tmp_path: Path) -> None:
    _write(tmp_path, "x.js", '''
app.get("/x", h);
''')
    assert ExpressExtractor().extract(tmp_path) == []


def test_picks_up_require_style(tmp_path: Path) -> None:
    _write(tmp_path, "x.js", '''
const express = require("express");
const app = express();
app.get("/x", handler);
''')
    [item] = ExpressExtractor().extract(tmp_path)
    assert item.http_method == "GET"
    assert item.path == "/x"
    assert item.handler_method == "handler"


def test_picks_up_es_module_style(tmp_path: Path) -> None:
    _write(tmp_path, "x.ts", '''
import express from "express";
const app = express();
app.get("/x", handler);
''')
    [item] = ExpressExtractor().extract(tmp_path)
    assert item.http_method == "GET"


# ── nestjs skip ────────────────────────────────────────────────────


def test_skips_nestjs_files(tmp_path: Path) -> None:
    """A file using @Controller from @nestjs/common shouldn't be picked
    up by ExpressExtractor even if it transitively imports express."""
    _write(tmp_path, "u.controller.ts", '''
import { Controller, Get } from "@nestjs/common";
import express from "express";

@Controller("/users")
export class UserController {
  @Get()
  list() { return []; }
}
''')
    assert ExpressExtractor().extract(tmp_path) == []


# ── methods ────────────────────────────────────────────────────────


def test_all_http_methods(tmp_path: Path) -> None:
    _write(tmp_path, "all.js", '''
import express from "express";
const app = express();
app.get("/g", h);
app.post("/p", h);
app.put("/u", h);
app.delete("/d", h);
app.patch("/pa", h);
app.options("/o", h);
app.head("/h", h);
app.all("/a", h);
''')
    items = ExpressExtractor().extract(tmp_path)
    methods = {i.http_method for i in items}
    assert methods == {"GET", "POST", "PUT", "DELETE", "PATCH",
                       "OPTIONS", "HEAD", "ANY"}


# ── router prefix ──────────────────────────────────────────────────


def test_router_use_prefix(tmp_path: Path) -> None:
    _write(tmp_path, "u.js", '''
import express from "express";
const router = express.Router();
const app = express();
app.use("/api", router);
router.get("/users", listUsers);
''')
    [item] = ExpressExtractor().extract(tmp_path)
    assert item.path == "/api/users"
    assert item.handler_method == "listUsers"


def test_router_without_use_keeps_relative_path(tmp_path: Path) -> None:
    _write(tmp_path, "u.js", '''
import express from "express";
const router = express.Router();
router.get("/users", h);
''')
    [item] = ExpressExtractor().extract(tmp_path)
    assert item.path == "/users"   # no prefix mounted


# ── middleware chain (multiple positional args before handler) ────


def test_handler_after_middleware_chain(tmp_path: Path) -> None:
    _write(tmp_path, "m.js", '''
import express from "express";
const app = express();
app.post("/u", authMW, validate, createUser);
''')
    [item] = ExpressExtractor().extract(tmp_path)
    assert item.handler_method == "createUser"


def test_anonymous_handler_marked(tmp_path: Path) -> None:
    _write(tmp_path, "anon.js", '''
import express from "express";
const app = express();
app.get("/x", (req, res) => { res.send("ok"); });
''')
    [item] = ExpressExtractor().extract(tmp_path)
    assert item.handler_method == "(anonymous)"


# ── test path skip ────────────────────────────────────────────────


def test_skips_spec_test_paths(tmp_path: Path) -> None:
    _write(tmp_path, "app.spec.ts", '''
import express from "express";
const app = express();
app.get("/x", h);
''')
    _write(tmp_path, "__tests__/route.js", '''
import express from "express";
const app = express();
app.get("/y", h);
''')
    assert ExpressExtractor().extract(tmp_path) == []


# ── jsdoc description ─────────────────────────────────────────────


def test_jsdoc_description_extracted(tmp_path: Path) -> None:
    _write(tmp_path, "d.js", '''
import express from "express";
const app = express();

/**
 * List all users.
 *
 * @returns {User[]}
 */
app.get("/users", listUsers);
''')
    [item] = ExpressExtractor().extract(tmp_path)
    assert item.description == "List all users."


def test_no_jsdoc_yields_no_description(tmp_path: Path) -> None:
    _write(tmp_path, "x.js", '''
import express from "express";
const app = express();
app.get("/x", h);
''')
    [item] = ExpressExtractor().extract(tmp_path)
    assert item.description is None


# ── line number ────────────────────────────────────────────────────


def test_line_number(tmp_path: Path) -> None:
    _write(tmp_path, "ln.js", '''
import express from "express";
const app = express();

app.get("/x", h);
''')
    [item] = ExpressExtractor().extract(tmp_path)
    assert item.line_number == 5
