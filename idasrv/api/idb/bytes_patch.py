"""Patch database bytes."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.bytes_patch",
    group="idb",
    summary="Patch database bytes.",
    description="Writes bytes through IDA patch_bytes so IDA tracks original values.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "data": {"type": "string", "description": "Base64-encoded bytes."},
            "data_hex": {"type": "string", "description": "Hexadecimal bytes."},
        },
        "required": ["ea"],
        "oneOf": [{"required": ["data"]}, {"required": ["data_hex"]}],
    },
    handler=_ops_idb.bytes_patch,
    returns=RESULT_DESCRIPTIONS["idb.bytes_patch"],
    errors=(TIMEOUT,),
)
