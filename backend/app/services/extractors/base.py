"""Base types for interface extractors.

ExtractedInterface is the neutral representation each extractor produces
for inbound (server-side) endpoints. ExtractedFeignInterface adds outbound
(client-side) declaration metadata. Conversion to DB rows happens in a
writer module elsewhere.
"""
from __future__ import annotations

from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel


class ExtractedInterface(BaseModel):
    """One endpoint extracted from source code or API docs.

    Fields:
      http_method   GET/POST/PUT/DELETE/PATCH/...
      path          URL path, possibly with {param} placeholders
      handler_class fully-qualified or short class name
      handler_method method name
      file_path     path relative to the code root
      line_number   1-indexed line of the @Mapping annotation
      description   raw business description from the source (Javadoc or
                    `@Operation(summary=..., description=...)`). Fed to AI
                    later to compute the structured `business_summary` /
                    `sensitivity` / `op_type` / `risk_level` columns.
      extraction_source  "regex" (deterministic extractor) or "llm" (a
                    gap-fill pass caught a route the regex missed). Carried
                    through to the service_interfaces column so the UI can
                    flag lower-confidence LLM-derived endpoints.
    """

    http_method: str
    path: str
    handler_class: str | None = None
    handler_method: str | None = None
    file_path: str | None = None
    line_number: int | None = None
    description: str | None = None
    extraction_source: str = "regex"


class ExtractedFeignMethod(BaseModel):
    """One method of an `@FeignClient` interface."""

    http_method: str
    path: str
    handler_method: str
    line_number: int
    description: str | None = None


class ExtractedFeignInterface(BaseModel):
    """One `@FeignClient` interface — the outbound API contract.

    Fields:
      interface_fqn   com.x.y.TenantClient
      target_service  the `value`/`name` arg of @FeignClient → "tap"
      base_url        the `url` arg, as written
      resolution      "literal" (concrete URL), "variable" (${...}), or
                      "unresolved" (computed/missing)
      file_path       path relative to the code root
      line_number     1-indexed line of the @FeignClient annotation
      description     class-level Javadoc (interface purpose)
      methods         one ExtractedFeignMethod per declared method
    """

    interface_fqn: str
    target_service: str | None = None
    base_url: str | None = None
    resolution: Literal["literal", "variable", "unresolved"] = "unresolved"
    file_path: str | None = None
    line_number: int | None = None
    description: str | None = None
    methods: list[ExtractedFeignMethod] = []


class Extractor(Protocol):
    """Protocol every per-language/framework inbound extractor implements."""

    def extract(self, code_root: Path) -> list[ExtractedInterface]: ...
