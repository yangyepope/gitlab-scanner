"""Tests for Gin (Go) extractor."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.services.extractors import GinExtractor


def _write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


# ── framework guard ────────────────────────────────────────────────


def test_skips_files_not_importing_gin(tmp_path: Path) -> None:
    _write(tmp_path, "x.go", '''
package main
r.GET("/x", h)
''')
    assert GinExtractor().extract(tmp_path) == []


def test_picks_up_gin_import(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", '''
package main
import "github.com/gin-gonic/gin"

func setup(r *gin.Engine) {
    r.GET("/x", listX)
}
''')
    [item] = GinExtractor().extract(tmp_path)
    assert item.http_method == "GET"
    assert item.path == "/x"
    assert item.handler_method == "listX"


# ── all methods ────────────────────────────────────────────────────


def test_all_methods(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", '''
package main
import "github.com/gin-gonic/gin"

func setup(r *gin.Engine) {
    r.GET("/g", h)
    r.POST("/p", h)
    r.PUT("/u", h)
    r.DELETE("/d", h)
    r.PATCH("/pa", h)
    r.OPTIONS("/o", h)
    r.HEAD("/h", h)
    r.Any("/a", h)
}
''')
    items = GinExtractor().extract(tmp_path)
    methods = {i.http_method for i in items}
    assert methods == {"GET", "POST", "PUT", "DELETE", "PATCH",
                       "OPTIONS", "HEAD", "ANY"}


# ── Group prefix ───────────────────────────────────────────────────


def test_group_prefix(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", '''
package main
import "github.com/gin-gonic/gin"

func setup(r *gin.Engine) {
    v1 := r.Group("/v1")
    v1.GET("/users", listUsers)
}
''')
    [item] = GinExtractor().extract(tmp_path)
    assert item.path == "/v1/users"


def test_nested_group_prefix_stacks(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", '''
package main
import "github.com/gin-gonic/gin"

func setup(r *gin.Engine) {
    v1 := r.Group("/v1")
    admin := v1.Group("/admin")
    admin.DELETE("/users/:id", deleteUser)
}
''')
    [item] = GinExtractor().extract(tmp_path)
    assert item.path == "/v1/admin/users/:id"
    assert item.http_method == "DELETE"


# ── handler shapes ─────────────────────────────────────────────────


def test_anonymous_handler_marked(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", '''
package main
import "github.com/gin-gonic/gin"

func setup(r *gin.Engine) {
    r.GET("/x", func(c *gin.Context) { c.JSON(200, gin.H{}) })
}
''')
    [item] = GinExtractor().extract(tmp_path)
    assert item.handler_method == "(anonymous)"


def test_selector_handler_dotted_form(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", '''
package main
import "github.com/gin-gonic/gin"

func setup(r *gin.Engine, h *Handler) {
    r.POST("/x", h.CreateThing)
}
''')
    [item] = GinExtractor().extract(tmp_path)
    assert item.handler_method == "h.CreateThing"


def test_middleware_chain_picks_last(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", '''
package main
import "github.com/gin-gonic/gin"

func setup(r *gin.Engine) {
    r.POST("/u", AuthMW, ValidateMW, CreateUser)
}
''')
    [item] = GinExtractor().extract(tmp_path)
    assert item.handler_method == "CreateUser"


# ── line comment description ───────────────────────────────────────


def test_leading_comments_become_description(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", '''
package main
import "github.com/gin-gonic/gin"

func setup(r *gin.Engine) {
    // ListUsers returns all users.
    // Only available to admin role.
    r.GET("/users", listUsers)
}
''')
    [item] = GinExtractor().extract(tmp_path)
    assert "ListUsers returns all users." in item.description
    assert "admin role" in item.description


def test_no_comments_yields_no_description(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", '''
package main
import "github.com/gin-gonic/gin"

func setup(r *gin.Engine) {
    r.GET("/x", h)
}
''')
    [item] = GinExtractor().extract(tmp_path)
    assert item.description is None


# ── test path skip ─────────────────────────────────────────────────


def test_skips_test_files(tmp_path: Path) -> None:
    _write(tmp_path, "router_test.go", '''
package main
import "github.com/gin-gonic/gin"

func setup(r *gin.Engine) {
    r.GET("/x", h)
}
''')
    assert GinExtractor().extract(tmp_path) == []


# ── line number ────────────────────────────────────────────────────


def test_line_number(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", '''
package main
import "github.com/gin-gonic/gin"

func setup(r *gin.Engine) {
    r.GET("/x", h)
}
''')
    [item] = GinExtractor().extract(tmp_path)
    assert item.line_number == 6
