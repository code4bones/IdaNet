"""Write a function comment."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.comment_func_set",
    group="idb",
    summary="Write a function comment.",
    description="Sets or clears a comment on the containing function.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "repeatable": {"type": "boolean", "default": False, "description": "Select the repeatable comment."},
            "comment": {"type": "string", "description": "Comment text. An empty string clears the comment.", "default": ""},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.comment_func_set,
    returns=RESULT_DESCRIPTIONS["idb.comment_func_set"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
