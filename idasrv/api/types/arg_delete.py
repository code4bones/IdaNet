"""Delete a prototype argument."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.arg_delete",
    group="types",
    summary="Delete a prototype argument.",
    description="Removes the argument selected by index from the stored function prototype.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "index": {"type": "integer", "minimum": 0},
        },
        "required": ["ea", "index"],
    },
    handler=_ops_types.arg_delete,
    returns=RESULT_DESCRIPTIONS["types.arg_delete"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
