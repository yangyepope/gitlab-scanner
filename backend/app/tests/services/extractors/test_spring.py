"""Tests for SpringExtractor.

These tests use synthetic Java code written to a tmp_path so we don't depend
on the real target repos. A separate smoke test (test_spring_smoke.py) runs
against the real sts repo when it's available.
"""
from __future__ import annotations

from pathlib import Path
from textwrap import dedent

import pytest

from app.services.extractors.spring import SpringExtractor


def write_java(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(dedent(content).lstrip(), encoding="utf-8")
    return p


@pytest.fixture
def extractor() -> SpringExtractor:
    return SpringExtractor()


def test_basic_rest_controller(extractor: SpringExtractor, tmp_path: Path) -> None:
    write_java(tmp_path, "com/example/UserController.java", """
        package com.example;

        import org.springframework.web.bind.annotation.*;

        @RestController
        @RequestMapping("/users")
        public class UserController {

            @GetMapping("/{id}")
            public User getUser(@PathVariable Long id) {
                return null;
            }

            @PostMapping
            public User createUser(@RequestBody User u) {
                return u;
            }
        }
    """)

    results = extractor.extract(tmp_path)

    assert len(results) == 2
    get = next(r for r in results if r.http_method == "GET")
    post = next(r for r in results if r.http_method == "POST")

    assert get.path == "/users/{id}"
    assert get.handler_class == "com.example.UserController"
    assert get.handler_method == "getUser"
    assert get.file_path == "com/example/UserController.java"

    assert post.path == "/users"
    assert post.handler_method == "createUser"


def test_non_controller_class_ignored(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "Service.java", """
        package com.example;

        @Service
        public class UserService {
            @GetMapping("/x")
            public String foo() { return ""; }
        }
    """)

    assert extractor.extract(tmp_path) == []


def test_plain_controller_with_no_class_prefix(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "Pkg.java", """
        package x;
        @Controller
        public class Pkg {
            @GetMapping("/foo")
            public String foo() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.path == "/foo"
    assert iface.http_method == "GET"


def test_value_keyword_arg(extractor: SpringExtractor, tmp_path: Path) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @RestController
        @RequestMapping(value = "/a")
        public class X {
            @GetMapping(value = "/b")
            public String b() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.path == "/a/b"


def test_path_keyword_arg(extractor: SpringExtractor, tmp_path: Path) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @RestController
        @RequestMapping(path = "/a")
        public class X {
            @GetMapping(path = "/b")
            public String b() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.path == "/a/b"


def test_request_mapping_with_method(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @RestController
        public class X {
            @RequestMapping(value = "/users", method = RequestMethod.POST)
            public String create() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.http_method == "POST"
    assert iface.path == "/users"


def test_request_mapping_multi_method(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @RestController
        public class X {
            @RequestMapping(
                value = "/users",
                method = { RequestMethod.POST, RequestMethod.PUT }
            )
            public String upsert() { return ""; }
        }
    """)

    results = extractor.extract(tmp_path)
    methods = sorted(r.http_method for r in results)
    assert methods == ["POST", "PUT"]
    assert all(r.path == "/users" for r in results)
    assert all(r.handler_method == "upsert" for r in results)


def test_method_less_request_mapping_single_any_row(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    """A @RequestMapping with no method= must yield ONE interface with
    method ANY — not 5 fanned-out rows (GET/POST/PUT/DELETE/PATCH).

    Regression for the aam-parent ExceptionController bug where 4 error-page
    handlers (/404 /500 /501 /503) produced 20 fake interfaces.
    """
    write_java(tmp_path, "ExceptionController.java", """
        package x;
        @RestController
        public class ExceptionController {
            @RequestMapping("/404")
            public String notFound() { return ""; }

            @RequestMapping("/500")
            public String serverError() { return ""; }

            @RequestMapping("/501")
            public String notImplemented() { return ""; }

            @RequestMapping("/503")
            public String serviceUnavailable() { return ""; }
        }
    """)

    results = extractor.extract(tmp_path)
    # Exactly 4 rows — one per path, NOT 4×5=20.
    assert len(results) == 4
    assert all(r.http_method == "ANY" for r in results)
    assert sorted(r.path for r in results) == ["/404", "/500", "/501", "/503"]


def test_multiple_paths_in_one_annotation(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @RestController
        public class X {
            @GetMapping({"/a", "/b"})
            public String dual() { return ""; }
        }
    """)

    results = extractor.extract(tmp_path)
    paths = sorted(r.path for r in results)
    assert paths == ["/a", "/b"]


def test_method_with_no_path_inherits_class_prefix(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @RestController
        @RequestMapping("/api/users")
        public class X {
            @PostMapping
            public String create() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.path == "/api/users"
    assert iface.http_method == "POST"


def test_handler_method_with_javadoc_in_between(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @RestController
        public class X {
            @GetMapping("/x")
            /** Some javadoc */
            public String fetch() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.handler_method == "fetch"


def test_handler_method_with_extra_annotations(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @RestController
        public class X {
            @GetMapping("/x")
            @Deprecated
            @ResponseStatus(HttpStatus.OK)
            public String fetch() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.handler_method == "fetch"


def test_generic_return_type(extractor: SpringExtractor, tmp_path: Path) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @RestController
        public class X {
            @GetMapping("/x")
            public Response<List<User>> list() { return null; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.handler_method == "list"


def test_test_directory_skipped(extractor: SpringExtractor, tmp_path: Path) -> None:
    write_java(tmp_path, "src/main/java/X.java", """
        package x;
        @RestController
        public class X {
            @GetMapping("/main")
            public String m() { return ""; }
        }
    """)
    write_java(tmp_path, "src/test/java/XTest.java", """
        package x;
        @RestController
        public class XTest {
            @GetMapping("/test")
            public String t() { return ""; }
        }
    """)

    results = extractor.extract(tmp_path)
    paths = [r.path for r in results]
    assert paths == ["/main"]


def test_class_without_package(extractor: SpringExtractor, tmp_path: Path) -> None:
    write_java(tmp_path, "X.java", """
        @RestController
        public class X {
            @GetMapping("/a")
            public String a() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.handler_class == "X"


def test_multiline_annotation_args(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @RestController
        public class X {
            @RequestMapping(
                value = "/users",
                method = RequestMethod.GET
            )
            public String list() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.http_method == "GET"
    assert iface.path == "/users"
    assert iface.handler_method == "list"


def test_line_number_is_annotation_line(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "X.java", """
        package x;

        @RestController
        public class X {

            @GetMapping("/a")
            public String a() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    # @GetMapping is on line 6 (1-indexed)
    assert iface.line_number == 6


def test_malformed_file_does_not_crash(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "Broken.java", """
        package x;
        @RestController
        public class Broken {
            @GetMapping("/x"
            // unclosed annotation, but other class is fine
        }
    """)
    write_java(tmp_path, "Good.java", """
        package x;
        @RestController
        public class Good {
            @GetMapping("/g")
            public String g() { return ""; }
        }
    """)

    results = extractor.extract(tmp_path)
    paths = [r.path for r in results]
    assert "/g" in paths


def test_class_prefix_no_trailing_or_leading_slash_issues(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "X.java", """
        package x;
        @RestController
        @RequestMapping("api")
        public class X {
            @GetMapping("users")
            public String users() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.path == "/api/users"


def test_empty_directory(extractor: SpringExtractor, tmp_path: Path) -> None:
    assert extractor.extract(tmp_path) == []


def test_two_controllers_in_separate_files(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "A.java", """
        package x;
        @RestController
        @RequestMapping("/a")
        public class A {
            @GetMapping("/x") public String x() { return ""; }
        }
    """)
    write_java(tmp_path, "B.java", """
        package x;
        @RestController
        @RequestMapping("/b")
        public class B {
            @PostMapping("/y") public String y() { return ""; }
        }
    """)

    results = extractor.extract(tmp_path)
    by_method = {r.http_method: r for r in results}
    assert by_method["GET"].path == "/a/x"
    assert by_method["POST"].path == "/b/y"


# ── Java string-constant resolution ─────────────────────────────────


CONSTANTS_FILE = """
    package x.constants;
    public final class Endpoints {
        public static final String BASE = "/api/v1";
        public static final String AUTHORIZE = "/authorize";
        public static final String TOKEN = "/token";
        public static final String USERS = "/users";
    }
"""


def test_class_prefix_from_constant(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "constants/Endpoints.java", CONSTANTS_FILE)
    write_java(tmp_path, "ctrl/X.java", """
        package x.ctrl;
        @RestController
        @RequestMapping(Endpoints.BASE)
        public class X {
            @GetMapping("/list")
            public String list() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.path == "/api/v1/list"


def test_method_path_from_constant(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "constants/Endpoints.java", CONSTANTS_FILE)
    write_java(tmp_path, "ctrl/X.java", """
        package x.ctrl;
        @RestController
        public class X {
            @GetMapping(Endpoints.AUTHORIZE)
            public String go() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.path == "/authorize"


def test_array_of_constants(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "constants/Endpoints.java", CONSTANTS_FILE)
    write_java(tmp_path, "ctrl/X.java", """
        package x.ctrl;
        @RestController
        public class X {
            @GetMapping({ Endpoints.AUTHORIZE, Endpoints.TOKEN })
            public String multi() { return ""; }
        }
    """)

    results = extractor.extract(tmp_path)
    paths = sorted(r.path for r in results)
    assert paths == ["/authorize", "/token"]


def test_value_with_constant(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "constants/Endpoints.java", CONSTANTS_FILE)
    write_java(tmp_path, "ctrl/X.java", """
        package x.ctrl;
        @RestController
        public class X {
            @RequestMapping(value = Endpoints.USERS, method = RequestMethod.POST)
            public String create() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.http_method == "POST"
    assert iface.path == "/users"


def test_mixed_literal_and_constant(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "constants/Endpoints.java", CONSTANTS_FILE)
    write_java(tmp_path, "ctrl/X.java", """
        package x.ctrl;
        @RestController
        public class X {
            @GetMapping({ "/literal", Endpoints.USERS })
            public String mix() { return ""; }
        }
    """)

    results = extractor.extract(tmp_path)
    paths = sorted(r.path for r in results)
    assert paths == ["/literal", "/users"]


def test_unresolved_constant_skipped(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    # No constants file defined, so UnknownConst.X cannot resolve.
    write_java(tmp_path, "ctrl/X.java", """
        package x.ctrl;
        @RestController
        public class X {
            @GetMapping(UnknownConst.X)
            public String huh() { return ""; }
        }
    """)

    results = extractor.extract(tmp_path)
    # Falls back to "" → "/", but still gets handler info captured.
    assert len(results) == 1
    assert results[0].path == "/"
    assert results[0].handler_method == "huh"


def test_constant_in_class_prefix_and_method(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "constants/Endpoints.java", CONSTANTS_FILE)
    write_java(tmp_path, "ctrl/X.java", """
        package x.ctrl;
        @RestController
        @RequestMapping(Endpoints.BASE)
        public class X {
            @GetMapping(Endpoints.USERS)
            public String list() { return ""; }
        }
    """)

    [iface] = extractor.extract(tmp_path)
    assert iface.path == "/api/v1/users"


def test_constants_in_test_dir_ignored(
    extractor: SpringExtractor, tmp_path: Path
) -> None:
    write_java(tmp_path, "src/test/java/TestConstants.java", """
        package x;
        public final class TestConstants {
            public static final String PATH = "/should-be-ignored";
        }
    """)
    write_java(tmp_path, "src/main/java/ctrl/X.java", """
        package x;
        @RestController
        public class X {
            @GetMapping(TestConstants.PATH)
            public String f() { return ""; }
        }
    """)
    results = extractor.extract(tmp_path)
    assert results[0].path == "/"  # unresolved → fallback
