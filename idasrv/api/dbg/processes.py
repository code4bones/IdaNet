"""Enumerate OS processes visible to the debugger."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import filter_rows, get_regex, get_str


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    result = ctx.dbg.processes()
    needle = get_str(params, "name_contains", default=None, allow_empty=True)
    name_regex = get_regex(params, "name_regex")
    rows = result.get("processes", [])
    if needle:
        rows = [row for row in rows if needle.lower() in str(row.get("name", "")).lower()]
    rows = filter_rows(rows, name=name_regex)
    result = dict(result)
    result["processes"] = rows
    result["count"] = len(rows)
    return result


METHOD = MethodSpec(
    name="dbg.processes",
    group="dbg",
    summary="Take a snapshot of OS processes for attach, with optional regex name filtering.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name_contains": {"type": "string"},
            "name_regex": {"type": "string"},
        },
    },
    handler=handle,
)
