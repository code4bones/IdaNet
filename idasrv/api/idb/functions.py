"""List database functions."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import address, filter_rows, get_int, get_regex, regex_search_any


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    offset = get_int(params, "offset", default=0, minimum=0)
    limit = get_int(params, "limit", default=1000, minimum=1, maximum=10000)
    name_regex = get_regex(params, "name_regex")
    address_regex = get_regex(params, "address_regex")
    assert offset is not None and limit is not None

    def collect() -> dict[str, Any]:
        import ida_funcs

        rows = []
        for index in range(int(ida_funcs.get_func_qty())):
            func = ida_funcs.getn_func(index)
            if func is None:
                continue
            rows.append(
                {
                    "index": index,
                    "ea": address(func.start_ea),
                    "start": address(func.start_ea),
                    "end": address(func.end_ea),
                    "size": int(func.end_ea - func.start_ea),
                    "name": ida_funcs.get_func_name(func.start_ea) or "",
                    "flags": int(func.flags),
                }
            )
        rows = filter_rows(rows, name=name_regex)
        if address_regex is not None:
            rows = [
                row
                for row in rows
                if regex_search_any(address_regex, row.get("ea"), row.get("start"), row.get("end"))
            ]
        total = len(rows)
        page = rows[offset : offset + limit]
        return {"total": total, "offset": offset, "count": len(page), "functions": page}

    return ctx.bridge.call(collect, write=False, timeout=20.0, description="idb.functions")


METHOD = MethodSpec(
    name="idb.functions",
    group="idb",
    summary="List functions with pagination and optional regex filters on name or address.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "offset": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 10000, "default": 1000},
            "name_regex": {"type": "string"},
            "address_regex": {"type": "string"},
        },
    },
    handler=handle,
)
