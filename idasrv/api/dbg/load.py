"""Load a debugger backend."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import get_bool, get_str


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = get_str(params, "name", default="linux")
    remote = get_bool(params, "remote", default=False)
    assert name is not None
    return ctx.dbg.load(name, remote)


METHOD = MethodSpec(
    name="dbg.load",
    group="dbg",
    summary="Load an IDA debugger backend such as linux or gdb.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string", "default": "linux"},
            "remote": {"type": "boolean", "default": False},
        },
    },
    handler=handle,
)
