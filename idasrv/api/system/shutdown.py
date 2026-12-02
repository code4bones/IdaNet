"""Stop the HTTP server and debugger hooks."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ctx.schedule_shutdown()
    return {
        "shutting_down": True,
        "instance_id": ctx.instance.instance_id,
    }


METHOD = MethodSpec(
    name="system.shutdown",
    group="system",
    summary="Stop the RPC server and remove the discovery record.",
    kind="sync",
    params={"type": "object", "properties": {}},
    handler=handle,
)
