"""Apply a function prototype."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.function_type_apply",
    group="idb",
    summary="Apply a function prototype.",
    description="Parses a C function declaration and applies it to the function entry.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "decl": {"type": "string", "description": "C function declaration.", "minLength": 1},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295},
        },
        "required": ["ea", "decl"],
    },
    handler=_ops_idb.function_type_apply,
    returns=RESULT_DESCRIPTIONS["idb.function_type_apply"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
