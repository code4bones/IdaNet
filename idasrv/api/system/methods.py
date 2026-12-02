"""List registered RPC methods."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import get_regex, regex_search


def describe_methods(ctx: Any, params: dict[str, Any] | None = None) -> dict[str, Any]:
    name_regex = get_regex(params or {}, "name_regex")
    methods = [
        item for item in ctx.registry.list() if regex_search(name_regex, item.get("name"))
    ]
    groups: dict[str, list[dict[str, Any]]] = {}
    for item in methods:
        groups.setdefault(str(item.get("group", "other")), []).append(item)
    return {
        "instance_id": ctx.instance.instance_id,
        "count": len(methods),
        "groups": groups,
        "methods": methods,
    }


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    return describe_methods(ctx, params)


METHOD = MethodSpec(
    name="system.methods",
    group="system",
    summary="Return the registered RPC method catalogue with an optional name regex filter.",
    kind="sync",
    params={"type": "object", "properties": {"name_regex": {"type": "string"}}},
    handler=handle,
)
