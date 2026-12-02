"""Read or update function flags."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.function_flags",
    group="idb",
    summary="Read or update function flags.",
    description="Reads function flags when flags is omitted. Frame and tail flags are managed by IDA.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.function_flags,
    returns=RESULT_DESCRIPTIONS["idb.function_flags"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
