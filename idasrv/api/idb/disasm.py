"""Disassemble a range of instructions."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import address, get_address, get_int, get_regex, regex_search


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params, "ea", required=True)
    count = get_int(params, "count", default=1, minimum=1, maximum=10000)
    flags = get_int(params, "flags", default=0, minimum=0, maximum=0xFFFFFFFF)
    text_regex = get_regex(params, "text_regex")
    assert ea is not None and count is not None and flags is not None

    def collect() -> dict[str, Any]:
        import ida_bytes
        import ida_lines

        rows = []
        current = ea
        for _ in range(count):
            line = ida_lines.generate_disasm_line(current, flags)
            size = int(ida_bytes.get_item_size(current))
            rows.append(
                {
                    "ea": address(current),
                    "size": size,
                    "text": ida_lines.tag_remove(line) if line else "",
                }
            )
            if size <= 0:
                break
            current += size
        if text_regex is not None:
            rows = [row for row in rows if regex_search(text_regex, row.get("text"))]
        return {"start": address(ea), "count": len(rows), "items": rows}

    return ctx.bridge.call(collect, write=False, timeout=20.0, description="idb.disasm")


METHOD = MethodSpec(
    name="idb.disasm",
    group="idb",
    summary="Disassemble up to 10000 instructions with an optional regex text filter.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"]},
            "count": {"type": "integer", "minimum": 1, "maximum": 10000, "default": 1},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295, "default": 0},
            "text_regex": {"type": "string"},
        },
        "required": ["ea"],
    },
    handler=handle,
)
