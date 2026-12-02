"""Enumerate debuggee modules."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import filter_rows, get_regex, regex_search_any


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name_regex = get_regex(params, "name_regex")
    address_regex = get_regex(params, "address_regex")
    result = ctx.dbg.modules()
    rows = filter_rows(result.get("modules", []), name=name_regex)
    if address_regex is not None:
        rows = [
            row
            for row in rows
            if regex_search_any(address_regex, row.get("base"), row.get("rebase_to"))
        ]
    result = dict(result)
    result["modules"] = rows
    result["count"] = len(rows)
    return result


METHOD = MethodSpec(
    name="dbg.modules",
    group="dbg",
    summary="List loaded modules with base, size and rebase address, with regex filters.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name_regex": {"type": "string"},
            "address_regex": {"type": "string"},
        },
    },
    handler=handle,
)
