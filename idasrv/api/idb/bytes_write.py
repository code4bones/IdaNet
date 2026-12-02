"""Write database bytes."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.bytes_write",
    group="idb",
    summary="Write database bytes.",
    description="Writes bytes directly through IDA put_bytes.",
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
    handler=_ops_idb.bytes_write,
    returns=RESULT_DESCRIPTIONS["idb.bytes_write"],
    errors=(TIMEOUT,),
)
