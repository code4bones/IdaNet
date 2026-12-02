"""Delete a function definition."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.function_delete",
    group="idb",
    summary="Delete a function definition.",
    description="Removes the function containing ea from the database.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.function_delete,
    returns=RESULT_DESCRIPTIONS["idb.function_delete"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
