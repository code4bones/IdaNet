"""Create a data item."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.item_make_data",
    group="idb",
    summary="Create a data item.",
    description="Defines scalar data, a structure or alignment at ea. A structure requires tid.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "kind": {"type": "string", "enum": ["byte", "word", "dword", "qword", "float", "double", "struct", "align"]},
            "size": {"type": "integer", "minimum": 1, "maximum": 16777216, "default": 1},
            "force": {"type": "boolean", "default": False},
            "tid": {"type": ["integer", "string"], "minimum": 0, "maximum": 18446744073709551615},
            "alignment": {"type": "integer", "minimum": 0, "maximum": 31, "default": 0},
        },
        "required": ["ea", "kind"],
        "if": {"properties": {"kind": {"const": "struct"}}},
        "then": {"required": ["tid"]},
    },
    handler=_ops_idb.item_make_data,
    returns=RESULT_DESCRIPTIONS["idb.item_make_data"],
    errors=(TIMEOUT,),
)
