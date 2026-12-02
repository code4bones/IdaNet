"""Write an extra comment line."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.comment_extra_set",
    group="idb",
    summary="Write an extra comment line.",
    description="Sets the selected line before or after an item.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "kind": {"type": "string", "enum": ["prev", "next"], "default": "prev"},
            "line": {"type": "integer", "minimum": 0, "maximum": 10000, "default": 0},
            "comment": {"type": "string", "description": "Comment text. An empty string clears the comment.", "default": ""},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.comment_extra_set,
    returns=RESULT_DESCRIPTIONS["idb.comment_extra_set"],
    errors=(TIMEOUT,),
)
