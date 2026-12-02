"""Get address names."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.name_get",
    group="idb",
    summary="Get address names.",
    description="Reads the primary name and its formatted variants.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295, "default": 0},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.name_get,
    returns=RESULT_DESCRIPTIONS["idb.name_get"],
    errors=(TIMEOUT,),
)
