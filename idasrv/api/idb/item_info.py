"""Read database item metadata."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.item_info",
    group="idb",
    summary="Read database item metadata.",
    description="Returns IDA flags, classifications and plain-text disassembly at ea.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.item_info,
    returns=RESULT_DESCRIPTIONS["idb.item_info"],
    errors=(TIMEOUT,),
)
