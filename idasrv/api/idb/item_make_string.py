"""Create a string literal."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.item_make_string",
    group="idb",
    summary="Create a string literal.",
    description="Defines a string item using a byte length and an optional IDA string type.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "size": {"type": "integer", "minimum": 1, "maximum": 16777216},
            "strtype": {"type": "integer", "minimum": 0, "maximum": 4294967295},
        },
        "required": ["ea", "size"],
    },
    handler=_ops_idb.item_make_string,
    returns=RESULT_DESCRIPTIONS["idb.item_make_string"],
    errors=(TIMEOUT,),
)
