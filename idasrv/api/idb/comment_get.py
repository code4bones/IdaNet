"""Read an item comment."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.comment_get",
    group="idb",
    summary="Read an item comment.",
    description="Selects the normal or repeatable comment at the given address.",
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
    handler=_ops_idb.comment_get,
    returns=RESULT_DESCRIPTIONS["idb.comment_get"],
    errors=(TIMEOUT,),
)
