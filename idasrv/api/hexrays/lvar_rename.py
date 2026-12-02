"""Rename a decompiler local variable."""

from idasrv.api import _ops_hexrays
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="hexrays.lvar_rename",
    group="hexrays",
    summary="Rename a decompiler local variable.",
    description="Persists a user-supplied name on a variable selected by name or index.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "index": {"type": "integer", "minimum": 0},
            "name": {"type": "string", "description": "Current local variable name. Use the index for ambiguous names."},
            "new_name": {"type": "string", "description": "New variable name.", "minLength": 1},
        },
        "required": ["ea", "new_name"],
        "oneOf": [{"required": ["index"]}, {"required": ["name"]}],
    },
    handler=_ops_hexrays.lvar_rename,
    returns=RESULT_DESCRIPTIONS["hexrays.lvar_rename"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
