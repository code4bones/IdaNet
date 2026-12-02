"""Collect a call stack trace."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import get_int, get_regex, regex_search_any


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    tid = get_int(params, "tid", default=None, minimum=0)
    address_regex = get_regex(params, "address_regex")
    result = ctx.dbg.stack(tid)
    rows = result.get("frames", [])
    if address_regex is not None:
        rows = [
            row
            for row in rows
            if regex_search_any(address_regex, row.get("callea"), row.get("funcea"), row.get("fp"))
        ]
    result = dict(result)
    result["frames"] = rows
    result["count"] = len(rows)
    return result


METHOD = MethodSpec(
    name="dbg.stack",
    group="dbg",
    summary="Collect a call stack trace with an optional regex filter on frame addresses.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "tid": {"type": "integer", "minimum": 0},
            "address_regex": {"type": "string"},
        },
    },
    handler=handle,
)
