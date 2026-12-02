"""Revert patched bytes."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.bytes_revert",
    group="idb",
    summary="Revert patched bytes.",
    description="Restores original values wherever IDA has a patch in the range.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "size": {"type": "integer", "minimum": 1, "maximum": 16777216},
        },
        "required": ["ea", "size"],
    },
    handler=_ops_idb.bytes_revert,
    returns=RESULT_DESCRIPTIONS["idb.bytes_revert"],
    errors=(TIMEOUT,),
)
