"""Apply a function prototype."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.prototype_set",
    group="types",
    summary="Apply a function prototype.",
    description="Applies a C function declaration with an optional IDA calling convention override.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "decl": {"type": "string", "description": "C type declaration.", "minLength": 1},
            "call_convention": {"type": "integer", "minimum": 0, "maximum": 4294967295},
        },
        "required": ["ea", "decl"],
    },
    handler=_ops_types.prototype_set,
    returns=RESULT_DESCRIPTIONS["types.prototype_set"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
