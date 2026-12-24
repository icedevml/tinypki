"""
Checks the examples in the API's documentation: every field has one, and requests and responses made from them the way
Swagger UI does it are accepted by the models. Runs inside the webapp container (see e2e.py):

    docker compose exec -T webapp python3 - < tests/e2e/openapi_examples.py
"""
import sys

from fastapi.routing import APIRoute
from pydantic import TypeAdapter, ValidationError

from app.app import app

spec = app.openapi()
problems = []


def sample(schema: dict, where: str):
    target = spec["components"]["schemas"][schema["$ref"].rsplit("/", 1)[1]] if "$ref" in schema else schema

    for source in (schema, target):
        if source.get("examples"):
            return source["examples"][0]

    if schema.get("default") is not None:
        return schema["default"]
    if "const" in target or "enum" in target:
        return target["const"] if "const" in target else target["enum"][0]
    for key in ("anyOf", "oneOf"):
        if key in target:
            return sample(target[key][0], where)
    if "properties" in target:
        return {name: sample(s, f"{where}.{name}") for name, s in target["properties"].items()}
    if target.get("type") == "array":
        return [sample(target["items"], f"{where}[]")]

    problems.append(f"{where}: no example")


def check(annotation, value, where: str) -> None:
    try:
        TypeAdapter(annotation).validate_python(value)
    except ValidationError as e:
        problems.append(f"{where}: {e}")


for route in (r for r in app.routes if isinstance(r, APIRoute) and r.include_in_schema):
    for method in route.methods:
        name = f"{method} {route.path_format}"
        operation = spec["paths"][route.path_format][method.lower()]

        if route.body_field:
            content = operation["requestBody"]["content"]["application/json"]
            named = content.get("examples") or {"generated": {"value": sample(content["schema"], name)}}

            for key, example in named.items():
                check(route.body_field.field_info.annotation, example["value"], f"{name} request, {key}")

        if route.response_field:
            content = operation["responses"][str(route.status_code or 200)]["content"]["application/json"]
            check(route.response_field.field_info.annotation, sample(content["schema"], name), f"{name} response")

print("\n".join(problems) or "ok")
sys.exit(bool(problems))
