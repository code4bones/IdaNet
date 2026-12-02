"""Read a function comment."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.comment_func_get",
    group="idb",
    summary="Read a function comment.",
    description="Resolves the containing function, then reads its normal or repeatable comment.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "repeatable": {"type": "boolean", "default": False, "description": "Select the repeatable comment."},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.comment_func_get,
    returns=RESULT_DESCRIPTIONS["idb.comment_func_get"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
