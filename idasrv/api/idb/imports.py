"""List imported modules and symbols."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import address, get_int, get_regex, get_str, regex_search


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    limit = get_int(params, "limit_per_module", default=1000, minimum=1, maximum=100000)
    module_contains = get_str(params, "module_contains", default=None, allow_empty=True)
    module_regex = get_regex(params, "module_regex")
    symbol_regex = get_regex(params, "symbol_regex")
    address_regex = get_regex(params, "address_regex")
    assert limit is not None

    def collect() -> dict[str, Any]:
        import ida_nalt

        modules = []
        total_modules = int(ida_nalt.get_import_module_qty())
        for index in range(total_modules):
            module_name = ida_nalt.get_import_module_name(index) or ""
            if module_contains and module_contains.lower() not in str(module_name).lower():
                continue
            if not regex_search(module_regex, module_name):
                continue
            imports = []

            def callback(ea: int, name: str | None, ordinal: int) -> int:
                symbol = name or ""
                if not regex_search(symbol_regex, symbol):
                    return 1
                ea_text = address(ea)
                if not regex_search(address_regex, ea_text):
                    return 1
                if len(imports) >= limit:
                    return 0
                imports.append(
                    {
                        "ea": ea_text,
                        "name": symbol,
                        "ordinal": int(ordinal),
                    }
                )
                return 1

            rc = int(ida_nalt.enum_import_names(index, callback))
            modules.append(
                {
                    "index": index,
                    "name": module_name,
                    "result": rc,
                    "count": len(imports),
                    "imports": imports,
                }
            )
        return {
            "total_module_count": total_modules,
            "module_count": len(modules),
            "modules": modules,
        }

    return ctx.bridge.call(collect, write=False, timeout=60.0, description="idb.imports")


METHOD = MethodSpec(
    name="idb.imports",
    group="idb",
    summary="List imported modules and symbols with per-module limits and regex filters.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "limit_per_module": {"type": "integer", "minimum": 1, "maximum": 100000, "default": 1000},
            "module_contains": {"type": "string"},
            "module_regex": {"type": "string"},
            "symbol_regex": {"type": "string"},
            "address_regex": {"type": "string"},
        },
    },
    handler=handle,
)
