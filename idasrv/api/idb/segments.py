"""List database segments."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import address, filter_rows, get_regex, regex_search_any


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name_regex = get_regex(params, "name_regex")
    class_regex = get_regex(params, "class_regex")
    address_regex = get_regex(params, "address_regex")

    def collect() -> dict[str, Any]:
        import ida_segment

        rows = []
        for index in range(int(ida_segment.get_segm_qty())):
            seg = ida_segment.getnseg(index)
            if seg is None:
                continue
            rows.append(
                {
                    "index": index,
                    "start": address(seg.start_ea),
                    "end": address(seg.end_ea),
                    "size": int(seg.end_ea - seg.start_ea),
                    "name": ida_segment.get_segm_name(seg) or "",
                    "class": ida_segment.get_segm_class(seg) or "",
                    "perm": int(seg.perm),
                    "bitness": int(seg.bitness),
                    "type": int(seg.type),
                    "sel": int(seg.sel),
                    "flags": int(seg.flags),
                }
            )
        rows = filter_rows(rows, name=name_regex, **{"class": class_regex})
        if address_regex is not None:
            rows = [
                row
                for row in rows
                if regex_search_any(address_regex, row.get("start"), row.get("end"))
            ]
        return {"count": len(rows), "segments": rows}

    return ctx.bridge.call(collect, write=False, timeout=20.0, description="idb.segments")


METHOD = MethodSpec(
    name="idb.segments",
    group="idb",
    summary="List segments with optional regex filters on name, class or address.",
    kind="sync",
    supports_defer=True,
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
