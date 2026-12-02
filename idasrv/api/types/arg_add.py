"""Add a prototype argument."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.arg_add",
    group="types",
    summary="Add a prototype argument.",
    description="Appends an argument to the stored function prototype, or inserts it at the supplied index.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
            "decl": {"type": "string", "description": "C type declaration.", "minLength": 1},
            "index": {"type": "integer", "minimum": 0},
            "comment": {"type": "string", "description": "Comment. An empty string clears it."},
        },
        "required": ["ea", "name", "decl"],
    },
    handler=_ops_types.arg_add,
    returns=RESULT_DESCRIPTIONS["types.arg_add"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
