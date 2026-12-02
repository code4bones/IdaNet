"""Full instance and debugger status."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    snapshot = ctx.instance.snapshot()
    snapshot["server"] = {
        "host": ctx.instance.host,
        "port": ctx.instance.port,
        "loopback_only": True,
    }
    snapshot["debugger"] = ctx.dbg.status()
    snapshot["method_count"] = len(ctx.registry.list())
    return snapshot


METHOD = MethodSpec(
    name="system.status",
    group="system",
    summary="Return instance identity, server address and debugger status.",
    kind="sync",
    params={"type": "object", "properties": {}},
    handler=handle,
)
