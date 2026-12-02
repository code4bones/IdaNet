"""JSON-RPC discovery alias."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.api.system.methods import describe_methods


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    return describe_methods(ctx, params)


METHOD = MethodSpec(
    name="rpc.discover",
    group="system",
    summary="Alias for system.methods with an optional name regex filter.",
    kind="sync",
    params={"type": "object", "properties": {"name_regex": {"type": "string"}}},
    handler=handle,
)
