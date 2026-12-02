"""List string literals."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import address, get_bool, get_int, get_regex, regex_search_any


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    offset = get_int(params, "offset", default=0, minimum=0)
    limit = get_int(params, "limit", default=1000, minimum=1, maximum=10000)
    minlen = get_int(params, "minlen", default=5, minimum=1, maximum=4096)
    only_7bit = get_bool(params, "only_7bit", default=True)
    text_regex = get_regex(params, "text_regex")
    address_regex = get_regex(params, "address_regex")
    assert offset is not None and limit is not None and minlen is not None

    def collect() -> dict[str, Any]:
        import ida_nalt
        import idautils

        strings = idautils.Strings()
        strings.setup(
            strtypes=[ida_nalt.STRTYPE_C],
            minlen=minlen,
            only_7bit=only_7bit,
        )
        rows = []
        for item in strings:
            try:
                text = str(item)
            except Exception:
                text = ""
            if text_regex is not None and not text_regex.search(text):
                continue
            ea = address(item.ea)
            if address_regex is not None and not regex_search_any(address_regex, ea):
                continue
            rows.append(
                {
                    "ea": ea,
                    "length": int(item.length),
                    "type": int(item.strtype),
                    "text": text,
                }
            )
        total = len(rows)
        page = rows[offset : offset + limit]
        return {"total": total, "offset": offset, "count": len(page), "strings": page}

    return ctx.bridge.call(collect, write=False, timeout=60.0, description="idb.strings")


METHOD = MethodSpec(
    name="idb.strings",
    group="idb",
    summary="List C string literals with pagination and optional regex filters.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "offset": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 10000, "default": 1000},
            "minlen": {"type": "integer", "minimum": 1, "maximum": 4096, "default": 5},
            "only_7bit": {"type": "boolean", "default": True},
            "text_regex": {"type": "string"},
            "address_regex": {"type": "string"},
        },
    },
    handler=handle,
)
