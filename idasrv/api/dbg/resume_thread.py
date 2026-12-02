"""Resume one debuggee thread."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import get_int


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    tid = get_int(params, "tid", required=True, minimum=1)
    assert tid is not None
    return ctx.dbg.resume_thread(tid)


METHOD = MethodSpec(
    name="dbg.resume_thread",
    group="dbg",
    summary="Resume one debuggee thread.",
    kind="sync",
    params={
        "type": "object",
        "properties": {"tid": {"type": "integer", "minimum": 1}},
        "required": ["tid"],
    },
    handler=handle,
)
