"""Summarize the current database."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    def collect() -> dict[str, Any]:
        import ida_funcs
        import ida_nalt
        import ida_segment
        import ida_strlist
        import idautils

        entries = list(idautils.Entries())
        return {
            "function_count": int(ida_funcs.get_func_qty()),
            "segment_count": int(ida_segment.get_segm_qty()),
            "entry_count": len(entries),
            "import_module_count": int(ida_nalt.get_import_module_qty()),
            "string_count": int(ida_strlist.get_strlist_qty()),
        }

    result = ctx.instance.snapshot()
    result.update(
        ctx.bridge.call(collect, write=False, timeout=20.0, description="idb.info")
    )
    return result


METHOD = MethodSpec(
    name="idb.info",
    group="idb",
    summary="Return instance metadata plus function, segment, entry, import and string counts.",
    kind="sync",
    supports_defer=True,
    params={"type": "object", "properties": {}},
    handler=handle,
)
