"""Return the last debugger event seen by the plugin."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"event": ctx.dbg.last_event()}


METHOD = MethodSpec(
    name="dbg.event_last",
    group="dbg",
    summary="Return the most recent debugger event captured by DBG_Hooks.",
    kind="sync",
    params={"type": "object", "properties": {}},
    handler=handle,
)
