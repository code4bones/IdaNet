"""Create an instruction."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.item_make_code",
    group="idb",
    summary="Create an instruction.",
    description="Asks the processor module to decode and create an instruction at ea.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.item_make_code,
    returns=RESULT_DESCRIPTIONS["idb.item_make_code"],
    errors=(TIMEOUT,),
)
