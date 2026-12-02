"""List breakpoints."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import filter_rows, get_regex, regex_search_any


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea_regex = get_regex(params, "ea_regex")
    condition_regex = get_regex(params, "condition_regex")
    result = ctx.dbg.bpt_list()
    rows = filter_rows(result.get("breakpoints", []), condition=condition_regex)
    if ea_regex is not None:
        rows = [row for row in rows if regex_search_any(ea_regex, row.get("ea"))]
    result = dict(result)
    result["breakpoints"] = rows
    result["count"] = len(rows)
    return result


METHOD = MethodSpec(
    name="dbg.bpt_list",
    group="dbg",
    summary="List breakpoints with optional regex filters on address or condition.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea_regex": {"type": "string"},
            "condition_regex": {"type": "string"},
        },
    },
    handler=handle,
)
