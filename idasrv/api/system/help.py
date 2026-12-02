"""Agent-oriented catalogue of all registered RPC methods."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.help import build_catalogue
from idasrv.util import get_regex, get_str


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    group = get_str(params, "group", default=None, allow_empty=True) or None
    kind = get_str(params, "kind", default=None, allow_empty=True) or None
    name_regex = get_regex(params, "name_regex")
    return build_catalogue(
        ctx.registry.specs(),
        ctx.instance.instance_id,
        group=group,
        kind=kind,
        name_regex=name_regex,
    )


METHOD = MethodSpec(
    name="system.help",
    group="system",
    summary="List every RPC method with a concise explanation and required/optional parameters.",
    kind="sync",
    description=(
        "Start here. Returns a grouped, agent-oriented catalogue of the live API. "
        "Use system.method_help with a method name for the full contract."
    ),
    params={
        "type": "object",
        "properties": {
            "group": {
                "type": "string",
                "enum": ["analysis", "dbg", "hexrays", "idb", "jobs", "script", "system", "types"],
                "description": "Optional namespace filter.",
            },
            "kind": {
                "type": "string",
                "enum": ["sync", "job"],
                "description": "Optional execution-kind filter.",
            },
            "name_regex": {"type": "string"},
        },
    },
    handler=handle,
)
