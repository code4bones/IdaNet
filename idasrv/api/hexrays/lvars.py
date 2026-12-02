"""List decompiler local variables."""

from idasrv.api import _ops_hexrays
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="hexrays.lvars",
    group="hexrays",
    summary="List decompiler local variables.",
    description="Lists variables from the containing function and applies regex filters before pagination.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "offset": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 10000, "default": 1000},
            "name_regex": {"type": "string", "description": "Case-insensitive regex searched against names."},
            "comment_regex": {"type": "string", "description": "Case-insensitive regex searched against comments."},
            "type_regex": {"type": "string", "description": "Case-insensitive regex searched against type declarations."},
            "address_regex": {"type": "string", "description": "Case-insensitive regex searched against variable definition addresses."},
        },
        "required": ["ea"],
    },
    handler=_ops_hexrays.lvars,
    returns=RESULT_DESCRIPTIONS["hexrays.lvars"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
