"""Set an address name."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.name_set",
    group="idb",
    summary="Set an address name.",
    description="Sets the symbol using IDA naming flags. An empty name clears the user name.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "name": {"type": "string", "description": "Symbol name. An empty string clears the user name."},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295, "default": 0},
        },
        "required": ["ea", "name"],
    },
    handler=_ops_idb.name_set,
    returns=RESULT_DESCRIPTIONS["idb.name_set"],
    errors=(TIMEOUT,),
)
