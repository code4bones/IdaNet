"""List cross-references for an address."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.errors import invalid_params
from idasrv.util import (
    address,
    get_address,
    get_bool,
    get_int,
    get_regex,
    get_str,
    regex_search_any,
)


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params, "ea", required=True)
    direction = get_str(params, "direction", default="both")
    code_only = get_bool(params, "code_only", default=False)
    limit = get_int(params, "limit", default=10000, minimum=1, maximum=100000)
    address_regex = get_regex(params, "address_regex")
    assert ea is not None and direction is not None and limit is not None
    if direction not in {"to", "from", "both"}:
        raise invalid_params("direction must be one of to, from, both", "direction")

    def collect() -> dict[str, Any]:
        import ida_xref

        rows = []

        def add(block: Any, label: str) -> None:
            if code_only and not block.iscode:
                return
            if not regex_search_any(address_regex, address(block.frm), address(block.to)):
                return
            rows.append(
                {
                    "from": address(block.frm),
                    "to": address(block.to),
                    "type": int(block.type),
                    "iscode": bool(block.iscode),
                    "user": bool(block.user),
                    "direction": label,
                }
            )

        if direction in {"from", "both"}:
            block = ida_xref.xrefblk_t()
            ok = bool(block.first_from(ea))
            while ok and len(rows) < limit:
                add(block, "from")
                ok = bool(block.next_from())
        if direction in {"to", "both"}:
            block = ida_xref.xrefblk_t()
            ok = bool(block.first_to(ea))
            while ok and len(rows) < limit:
                add(block, "to")
                ok = bool(block.next_to())
        return {"ea": address(ea), "direction": direction, "count": len(rows), "xrefs": rows[:limit]}

    return ctx.bridge.call(collect, write=False, timeout=30.0, description="idb.xrefs")


METHOD = MethodSpec(
    name="idb.xrefs",
    group="idb",
    summary="List code and data cross-references to or from an address, with regex filtering.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"]},
            "direction": {"type": "string", "enum": ["to", "from", "both"], "default": "both"},
            "code_only": {"type": "boolean", "default": False},
            "limit": {"type": "integer", "minimum": 1, "maximum": 100000, "default": 10000},
            "address_regex": {"type": "string"},
        },
        "required": ["ea"],
    },
    handler=handle,
)
