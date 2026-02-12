from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import httpx
import yaml


ALLOWED_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}


@dataclass
class ApiEndpoint:
    path: str
    methods: List[str]
    query_params: List[str]
    path_params: List[str]
    has_body: bool
    tags: List[str]


@dataclass
class GeneratedRequest:
    method: str
    path: str
    params: Dict[str, object]
    body: Optional[Dict[str, object]]
    operation_id: Optional[str]


def _load_spec_from_file(path: Path) -> Dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        return yaml.safe_load(raw) or {}
    return json.loads(raw)


def _load_spec_from_url(url: str, timeout: float, verify: bool) -> Dict[str, Any]:
    resp = httpx.get(url, timeout=timeout, verify=verify, follow_redirects=True)
    resp.raise_for_status()
    content_type = resp.headers.get("content-type", "")
    if "yaml" in content_type or url.endswith((".yaml", ".yml")):
        return yaml.safe_load(resp.text) or {}
    return resp.json()


def load_openapi_spec(
    spec_file: Optional[Path],
    spec_url: Optional[str],
    timeout: float,
    verify: bool,
) -> Dict[str, Any]:
    if spec_file and spec_url:
        raise ValueError("Provide either spec_file or spec_url, not both")
    if spec_file:
        return _load_spec_from_file(spec_file)
    if spec_url:
        return _load_spec_from_url(spec_url, timeout, verify)
    raise ValueError("spec_file or spec_url is required")


def _oas3_base_url(spec: Dict[str, Any]) -> Optional[str]:
    servers = spec.get("servers") or []
    if not servers:
        return None
    url = servers[0].get("url")
    return url


def _swagger2_base_url(spec: Dict[str, Any]) -> Optional[str]:
    host = spec.get("host")
    if not host:
        return None
    schemes = spec.get("schemes") or ["https"]
    scheme = schemes[0] if schemes else "https"
    base_path = spec.get("basePath") or ""
    if base_path and not base_path.startswith("/"):
        base_path = f"/{base_path}"
    return f"{scheme}://{host}{base_path}"


def _collect_parameters(items: Iterable[Dict[str, Any]]) -> Tuple[List[str], List[str], bool]:
    query: List[str] = []
    path: List[str] = []
    has_body = False
    for param in items:
        location = param.get("in")
        name = param.get("name")
        if location == "query" and name:
            query.append(name)
        elif location == "path" and name:
            path.append(name)
        elif location in {"body", "formData"}:
            has_body = True
    return query, path, has_body


def _resolve_ref(spec: Dict[str, Any], ref: str) -> Dict[str, Any]:
    if not ref.startswith("#/"):
        return {}
    parts = ref.lstrip("#/").split("/")
    node: Any = spec
    for part in parts:
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return {}
    return node if isinstance(node, dict) else {}


def _example_from_schema(spec: Dict[str, Any], schema: Dict[str, Any], depth: int = 0) -> Any:
    if depth > 5:
        return None
    if "$ref" in schema:
        resolved = _resolve_ref(spec, schema["$ref"])
        if resolved:
            return _example_from_schema(spec, resolved, depth + 1)
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if "enum" in schema and schema["enum"]:
        return schema["enum"][0]
    if "allOf" in schema and isinstance(schema["allOf"], list):
        merged = {}
        for item in schema["allOf"]:
            value = _example_from_schema(spec, item, depth + 1)
            if isinstance(value, dict):
                merged.update(value)
        return merged or None

    typ = schema.get("type")
    if not typ and "properties" in schema:
        typ = "object"

    if typ == "string":
        fmt = schema.get("format")
        if fmt == "date-time":
            return "2024-01-01T00:00:00Z"
        if fmt == "date":
            return "2024-01-01"
        if fmt == "uuid":
            return "00000000-0000-0000-0000-000000000000"
        return "test"
    if typ == "integer":
        return 1
    if typ == "number":
        return 1.0
    if typ == "boolean":
        return True
    if typ == "array":
        item_schema = schema.get("items") or {}
        return [_example_from_schema(spec, item_schema, depth + 1)]
    if typ == "object":
        props = schema.get("properties") or {}
        required = schema.get("required") or []
        obj: Dict[str, Any] = {}
        for key in required:
            if key in props:
                obj[key] = _example_from_schema(spec, props[key], depth + 1)
        if not obj:
            for key, value in list(props.items())[:3]:
                obj[key] = _example_from_schema(spec, value, depth + 1)
        return obj
    return None


def _resolve_parameter(spec: Dict[str, Any], param: Dict[str, Any]) -> Dict[str, Any]:
    if "$ref" in param:
        resolved = _resolve_ref(spec, param["$ref"])
        if resolved:
            return resolved
    return param


def generate_requests(
    spec: Dict[str, Any],
    include_optional: bool = False,
    server_override: Optional[str] = None,
) -> Tuple[Optional[str], List[GeneratedRequest]]:
    base_url, _ = parse_openapi(spec, server_override=server_override)
    paths = spec.get("paths") or {}
    results: List[GeneratedRequest] = []

    for path, path_item in paths.items():
        common_params = path_item.get("parameters") or []

        for method, operation in path_item.items():
            if method.lower() not in ALLOWED_METHODS:
                continue

            op_params = operation.get("parameters") or []
            params = {}
            path_values = {}

            for param in common_params + op_params:
                param = _resolve_parameter(spec, param)
                location = param.get("in")
                name = param.get("name")
                required = bool(param.get("required"))
                schema = param.get("schema") or param
                if not name:
                    continue
                if not required and not include_optional:
                    continue
                value = _example_from_schema(spec, schema) or "test"
                if location == "path":
                    path_values[name] = value
                elif location == "query":
                    params[name] = value

            resolved_path = path
            for key, value in path_values.items():
                resolved_path = resolved_path.replace(f"{{{key}}}", str(value))

            body = None
            if "requestBody" in operation:
                content = operation.get("requestBody", {}).get("content") or {}
                json_content = content.get("application/json") or {}
                schema = json_content.get("schema") or {}
                body = _example_from_schema(spec, schema) if schema else None
            else:
                for param in common_params + op_params:
                    param = _resolve_parameter(spec, param)
                    if param.get("in") == "body" and param.get("schema"):
                        body = _example_from_schema(spec, param.get("schema", {}))
                        break

            results.append(
                GeneratedRequest(
                    method=method.upper(),
                    path=resolved_path,
                    params=params,
                    body=body if isinstance(body, dict) else None,
                    operation_id=operation.get("operationId"),
                )
            )

    return base_url, results


def parse_openapi(spec: Dict[str, Any], server_override: Optional[str] = None) -> Tuple[Optional[str], List[ApiEndpoint]]:
    base_url: Optional[str]
    if "openapi" in spec:
        base_url = _oas3_base_url(spec)
    elif "swagger" in spec:
        base_url = _swagger2_base_url(spec)
    else:
        base_url = None

    if server_override:
        base_url = server_override

    paths = spec.get("paths") or {}
    endpoints: List[ApiEndpoint] = []

    for path, path_item in paths.items():
        methods: List[str] = []
        query_params: List[str] = []
        path_params: List[str] = []
        has_body = False
        tags: List[str] = []

        common_params = path_item.get("parameters") or []
        query_p, path_p, body_p = _collect_parameters(common_params)
        query_params.extend(query_p)
        path_params.extend(path_p)
        has_body = has_body or body_p

        for method, operation in path_item.items():
            if method.lower() not in ALLOWED_METHODS:
                continue
            methods.append(method.upper())
            op_params = operation.get("parameters") or []
            q, p, b = _collect_parameters(op_params)
            query_params.extend(q)
            path_params.extend(p)
            has_body = has_body or b
            if "requestBody" in operation:
                has_body = True
            op_tags = operation.get("tags") or []
            for tag in op_tags:
                if tag not in tags:
                    tags.append(tag)

        if methods:
            endpoints.append(
                ApiEndpoint(
                    path=path,
                    methods=sorted(set(methods)),
                    query_params=sorted(set(query_params)),
                    path_params=sorted(set(path_params)),
                    has_body=has_body,
                    tags=tags,
                )
            )

    return base_url, endpoints
