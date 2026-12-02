"""Read decompilation metadata."""

from idasrv.api import _ops_hexrays
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="hexrays.decompile_info",
    group="hexrays",
    summary="Read decompilation metadata.",
    description="Decompiles the containing function and reports its prototype, warnings and counts.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
        },
        "required": ["ea"],
    },
    handler=_ops_hexrays.decompile_info,
    returns=RESULT_DESCRIPTIONS["hexrays.decompile_info"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
