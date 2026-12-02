"""Read debuggee registers."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import filter_rows, get_int, get_regex, get_str


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    tid = get_int(params, "tid", default=None, minimum=0)
    name = get_str(params, "name", default=None, allow_empty=True)
    name_regex = get_regex(params, "name_regex")
    result = ctx.dbg.regs(tid)
    rows = result.get("registers", [])
    if name:
        rows = [row for row in rows if str(row.get("name", "")).lower() == name.lower()]
    rows = filter_rows(rows, name=name_regex)
    result = dict(result)
    result["registers"] = rows
    result["count"] = len(rows)
    return result


METHOD = MethodSpec(
    name="dbg.regs",
    group="dbg",
    summary="Read register values with exact or regex name filtering.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "tid": {"type": "integer", "minimum": 0},
            "name": {"type": "string"},
            "name_regex": {"type": "string"},
        },
    },
    handler=handle,
)
