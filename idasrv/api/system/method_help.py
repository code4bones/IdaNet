"""Full self-documentation for one registered RPC method."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.help import build_method_help
from idasrv.util import get_str


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = get_str(params, "name", required=True)
    assert name is not None
    spec = ctx.registry.get(name)
    return build_method_help(spec, ctx.instance.instance_id)


METHOD = MethodSpec(
    name="system.method_help",
    group="system",
    summary="Explain one method: parameters, optional fields, return value, errors and job workflow.",
    kind="sync",
    description=(
        "Return the full contract for a single method. Call system.help first to "
        "discover names, then use this method before constructing a non-trivial request."
    ),
    params={
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "description": "Exact RPC method name, for example dbg.mem_read.",
            }
        },
        "required": ["name"],
    },
    handler=handle,
)
