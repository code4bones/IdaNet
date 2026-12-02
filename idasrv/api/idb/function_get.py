"""Read function metadata."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.function_get",
    group="idb",
    summary="Read function metadata.",
    description="Resolves the function containing ea and describes its entry chunk.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.function_get,
    returns=RESULT_DESCRIPTIONS["idb.function_get"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
