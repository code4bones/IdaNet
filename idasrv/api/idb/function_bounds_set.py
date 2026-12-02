"""Change function entry bounds."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.function_bounds_set",
    group="idb",
    summary="Change function entry bounds.",
    description="Updates the start, exclusive end or both. The response reports each attempted change and the resulting bounds.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "start": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "end": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
        },
        "required": ["ea"],
        "anyOf": [{"required": ["start"]}, {"required": ["end"]}],
    },
    handler=_ops_idb.function_bounds_set,
    returns=RESULT_DESCRIPTIONS["idb.function_bounds_set"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
