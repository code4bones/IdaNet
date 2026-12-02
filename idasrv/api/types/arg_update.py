"""Edit a prototype argument."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.arg_update",
    group="types",
    summary="Edit a prototype argument.",
    description="Updates the name, type or comment of the argument selected by index.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "index": {"type": "integer", "minimum": 0},
            "name": {"type": "string", "description": "Replacement argument name."},
            "decl": {"type": "string", "description": "C type declaration.", "minLength": 1},
            "comment": {"type": "string", "description": "Comment. An empty string clears it."},
        },
        "required": ["ea", "index"],
        "anyOf": [{"required": ["name"]}, {"required": ["decl"]}, {"required": ["comment"]}],
    },
    handler=_ops_types.arg_update,
    returns=RESULT_DESCRIPTIONS["types.arg_update"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
