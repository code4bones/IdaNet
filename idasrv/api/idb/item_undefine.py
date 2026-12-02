"""Undefine database items."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.item_undefine",
    group="idb",
    summary="Undefine database items.",
    description="Clears item definitions over the supplied byte range.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "size": {"type": "integer", "minimum": 1, "maximum": 16777216, "default": 1},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295, "default": 0},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.item_undefine,
    returns=RESULT_DESCRIPTIONS["idb.item_undefine"],
    errors=(TIMEOUT,),
)
