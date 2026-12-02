"""Read the type stored at an address."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.get_at",
    group="types",
    summary="Read the type stored at an address.",
    description="Reads the type attached to an address without inferring a type.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
        },
        "required": ["ea"],
    },
    handler=_ops_types.get_at,
    returns=RESULT_DESCRIPTIONS["types.get_at"],
    errors=(TIMEOUT,),
)
