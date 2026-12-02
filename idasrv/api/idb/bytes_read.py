"""Read database bytes."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.bytes_read",
    group="idb",
    summary="Read database bytes.",
    description="Reads a contiguous range from the IDA database.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "size": {"type": "integer", "minimum": 1, "maximum": 16777216},
        },
        "required": ["ea", "size"],
    },
    handler=_ops_idb.bytes_read,
    returns=RESULT_DESCRIPTIONS["idb.bytes_read"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
