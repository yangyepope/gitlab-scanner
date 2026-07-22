"""Deterministic framework detection (系统画像 framework dimension)."""
from __future__ import annotations

from pathlib import Path

from app.services.profiling.framework import detect_framework

_POM = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>2.7.18</version>
  </parent>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>com.alibaba</groupId>
      <artifactId>fastjson</artifactId>
      <version>1.2.83</version>
    </dependency>
  </dependencies>
</project>
"""

_CONTROLLER = """package com.acme.web;
import org.springframework.web.bind.annotation.RestController;
@RestController
public class UserController {}
"""

_SERVICE = """package com.acme.svc;
import org.springframework.stereotype.Service;
@Service
public class UserService {}
"""


def _make_repo(root: Path) -> None:
    (root / "pom.xml").write_text(_POM, encoding="utf-8")
    web = root / "src/main/java/com/acme/web"
    svc = root / "src/main/java/com/acme/svc"
    web.mkdir(parents=True)
    svc.mkdir(parents=True)
    (web / "UserController.java").write_text(_CONTROLLER, encoding="utf-8")
    (svc / "UserService.java").write_text(_SERVICE, encoding="utf-8")


def test_detect_maven_spring_boot(tmp_path: Path) -> None:
    _make_repo(tmp_path)
    facts = detect_framework(tmp_path, declared_language="java")

    assert facts.build_tool == "maven"
    assert facts.framework == "Spring Boot"
    assert facts.framework_version == "2.7.18"
    assert facts.primary_language == "java"

    names = {d["name"] for d in facts.key_dependencies}
    assert "spring-boot-starter-web" in names
    assert "fastjson" in names
    # fastjson + spring-boot are flagged as key deps
    assert any(d["key"] for d in facts.key_dependencies if d["name"] == "fastjson")


def test_detect_layers(tmp_path: Path) -> None:
    _make_repo(tmp_path)
    facts = detect_framework(tmp_path)
    layers = {layer["name"]: layer for layer in facts.layers}

    assert "controller" in layers
    assert "service" in layers
    assert layers["controller"]["file_count"] == 1
    assert "com.acme.web" in layers["controller"]["packages"]


def test_empty_repo_is_safe(tmp_path: Path) -> None:
    facts = detect_framework(tmp_path, declared_framework="fastapi")
    # No build files → framework falls back to the declared manifest value.
    assert facts.framework == "fastapi"
    assert facts.build_tool is None
    assert facts.layers == []


def test_gradle_repo(tmp_path: Path) -> None:
    (tmp_path / "build.gradle").write_text(
        'plugins { id "org.springframework.boot" version "3.2.1" }\n'
        'dependencies { implementation "org.mybatis:mybatis:3.5.13" }\n',
        encoding="utf-8",
    )
    facts = detect_framework(tmp_path)
    assert facts.build_tool == "gradle"
    assert facts.framework == "Spring Boot"
    assert facts.framework_version == "3.2.1"
    assert any(d["name"] == "mybatis" for d in facts.key_dependencies)
