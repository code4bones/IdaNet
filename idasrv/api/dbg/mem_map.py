"""Enumerate debuggee memory regions."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import filter_rows, get_regex, regex_search_any


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name_regex = get_regex(params, "name_regex")
    class_regex = get_regex(params, "class_regex")
    address_regex = get_regex(params, "address_regex")
    result = ctx.dbg.memory_map()
    rows = filter_rows(result.get("ranges", []), name=name_regex, **{"class": class_regex})
    if address_regex is not None:
        rows = [
            row
            for row in rows
            if regex_search_any(address_regex, row.get("start"), row.get("end"), row.get("base"))
        ]
    result = dict(result)
    result["ranges"] = rows
    result["count"] = len(rows)
    return result


METHOD = MethodSpec(
    name="dbg.mem_map",
    group="dbg",
    summary="List debuggee memory ranges with optional regex filters on name, class or address.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name_regex": {"type": "string"},
            "class_regex": {"type": "string"},
            "address_regex": {"type": "string"},
        },
    },
    handler=handle,
)
