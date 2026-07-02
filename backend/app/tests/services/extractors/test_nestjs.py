"""Tests for NestJS (TS/JS) extractor."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.services.extractors import NestJsExtractor


def _write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


# ── framework guard ────────────────────────────────────────────────


def test_skips_files_without_nestjs_import(tmp_path: Path) -> None:
    _write(tmp_path, "x.ts", '''
@Controller("/x")
export class X {
  @Get() y() {}
}
''')
    assert NestJsExtractor().extract(tmp_path) == []


# ── controller + methods ───────────────────────────────────────────


def test_basic_controller_and_methods(tmp_path: Path) -> None:
    _write(tmp_path, "u.controller.ts", '''
import { Controller, Get, Post } from "@nestjs/common";

@Controller("/users")
export class UserController {
  @Get()
  list() { return []; }

  @Post()
  create() { return {}; }
}
''')
    items = NestJsExtractor().extract(tmp_path)
    pairs = sorted((i.http_method, i.path, i.handler_method) for i in items)
    assert pairs == [
        ("GET", "/users", "list"),
        ("POST", "/users", "create"),
    ]
    for i in items:
        assert i.handler_class == "UserController"


def test_method_path_appends_to_controller(tmp_path: Path) -> None:
    _write(tmp_path, "u.ts", '''
import { Controller, Get } from "@nestjs/common";

@Controller("/users")
export class U {
  @Get(":id")
  findOne() {}
}
''')
    [item] = NestJsExtractor().extract(tmp_path)
    assert item.path == "/users/:id"


def test_controller_without_path(tmp_path: Path) -> None:
    _write(tmp_path, "u.ts", '''
import { Controller, Get } from "@nestjs/common";

@Controller()
export class U {
  @Get("ping")
  ping() {}
}
''')
    [item] = NestJsExtractor().extract(tmp_path)
    assert item.path == "/ping"


def test_method_without_path(tmp_path: Path) -> None:
    _write(tmp_path, "u.ts", '''
import { Controller, Get } from "@nestjs/common";

@Controller("/u")
export class U {
  @Get()
  list() {}
}
''')
    [item] = NestJsExtractor().extract(tmp_path)
    assert item.path == "/u"


# ── all method decorators ─────────────────────────────────────────


def test_all_method_decorators(tmp_path: Path) -> None:
    _write(tmp_path, "u.ts", '''
import { Controller, Get, Post, Put, Delete, Patch, Options, Head, All } from "@nestjs/common";

@Controller("/x")
export class X {
  @Get() g() {}
  @Post() p() {}
  @Put() u() {}
  @Delete() d() {}
  @Patch() pa() {}
  @Options() o() {}
  @Head() h() {}
  @All() a() {}
}
''')
    methods = {i.http_method for i in NestJsExtractor().extract(tmp_path)}
    assert methods == {"GET", "POST", "PUT", "DELETE", "PATCH",
                       "OPTIONS", "HEAD", "ANY"}


# ── stacked decorators (param decorators interleaved) ─────────────


def test_method_with_param_decorators(tmp_path: Path) -> None:
    _write(tmp_path, "u.ts", '''
import { Controller, Get, Param } from "@nestjs/common";

@Controller("/u")
export class U {
  @Get(":id")
  @UseGuards(AuthGuard)
  findOne(@Param("id") id: string) { return id; }
}
''')
    [item] = NestJsExtractor().extract(tmp_path)
    assert item.handler_method == "findOne"


# ── async handler ─────────────────────────────────────────────────


def test_async_handler(tmp_path: Path) -> None:
    _write(tmp_path, "u.ts", '''
import { Controller, Get } from "@nestjs/common";

@Controller("/u")
export class U {
  @Get()
  async list() { return []; }
}
''')
    [item] = NestJsExtractor().extract(tmp_path)
    assert item.handler_method == "list"


# ── multiple controllers in one file ──────────────────────────────


def test_multiple_controllers_in_file(tmp_path: Path) -> None:
    _write(tmp_path, "ctls.ts", '''
import { Controller, Get } from "@nestjs/common";

@Controller("/a")
export class AController {
  @Get() aList() {}
}

@Controller("/b")
export class BController {
  @Get() bList() {}
}
''')
    items = NestJsExtractor().extract(tmp_path)
    pairs = sorted((i.path, i.handler_class, i.handler_method) for i in items)
    assert pairs == [
        ("/a", "AController", "aList"),
        ("/b", "BController", "bList"),
    ]


# ── jsdoc description ────────────────────────────────────────────


def test_jsdoc_description(tmp_path: Path) -> None:
    _write(tmp_path, "u.ts", '''
import { Controller, Get } from "@nestjs/common";

@Controller("/u")
export class U {
  /**
   * List all things.
   */
  @Get()
  list() {}
}
''')
    [item] = NestJsExtractor().extract(tmp_path)
    assert item.description == "List all things."


# ── test path skip ────────────────────────────────────────────────


def test_skips_spec_tests(tmp_path: Path) -> None:
    _write(tmp_path, "u.controller.spec.ts", '''
import { Controller, Get } from "@nestjs/common";

@Controller("/u")
export class U {
  @Get() list() {}
}
''')
    assert NestJsExtractor().extract(tmp_path) == []
