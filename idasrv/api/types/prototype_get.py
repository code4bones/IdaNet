"""Read a function prototype."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.prototype_get",
    group="types",
    summary="Read a function prototype.",
    description="Reads the type stored at an address and expands its return type and arguments.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
        },
        "required": ["ea"],
    },
    handler=_ops_types.prototype_get,
    returns=RESULT_DESCRIPTIONS["types.prototype_get"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
