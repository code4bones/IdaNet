"""Check the function decompilation cache."""

from idasrv.api import _ops_hexrays
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="hexrays.cache_has",
    group="hexrays",
    summary="Check the function decompilation cache.",
    description="Reports whether the containing function has a cached result.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
        },
        "required": ["ea"],
    },
    handler=_ops_hexrays.cache_has,
    returns=RESULT_DESCRIPTIONS["hexrays.cache_has"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
