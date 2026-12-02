"""Set a decompiler variable type."""

from idasrv.api import _ops_hexrays
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="hexrays.lvar_type_set",
    group="hexrays",
    summary="Set a decompiler variable type.",
    description="Applies a C type declaration to a variable selected by name or index.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "index": {"type": "integer", "minimum": 0},
            "name": {"type": "string", "description": "Current local variable name. Use the index for ambiguous names."},
            "decl": {"type": "string", "description": "C type declaration.", "minLength": 1},
        },
        "required": ["ea", "decl"],
        "oneOf": [{"required": ["index"]}, {"required": ["name"]}],
    },
    handler=_ops_hexrays.lvar_type_set,
    returns=RESULT_DESCRIPTIONS["hexrays.lvar_type_set"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
