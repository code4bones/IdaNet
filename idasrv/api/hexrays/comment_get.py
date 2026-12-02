"""Read a pseudocode comment."""

from idasrv.api import _ops_hexrays
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="hexrays.comment_get",
    group="hexrays",
    summary="Read a pseudocode comment.",
    description="Reads a user comment at the given address and position in the containing function.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "comment_ea": {"type": ["integer", "string"], "description": "Pseudocode comment location. Defaults to the function entry."},
            "itp": {"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "Hex-Rays ITP comment position. Defaults to ITP_SEMI."},
        },
        "required": ["ea"],
    },
    handler=_ops_hexrays.comment_get,
    returns=RESULT_DESCRIPTIONS["hexrays.comment_get"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
