"""Read original database bytes."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.bytes_original",
    group="idb",
    summary="Read original database bytes.",
    description="Returns the original values saved by IDA for the range.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "size": {"type": "integer", "minimum": 1, "maximum": 16777216},
        },
        "required": ["ea", "size"],
    },
    handler=_ops_idb.bytes_original,
    returns=RESULT_DESCRIPTIONS["idb.bytes_original"],
    errors=(TIMEOUT,),
)
