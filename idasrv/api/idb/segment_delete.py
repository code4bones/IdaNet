"""Remove a database segment."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.segment_delete",
    group="idb",
    summary="Remove a database segment.",
    description="Removes the segment containing ea. Defaults to retaining item definitions.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "flags": {"type": "integer", "minimum": 0, "maximum": 2147483647},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.segment_delete,
    returns=RESULT_DESCRIPTIONS["idb.segment_delete"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
