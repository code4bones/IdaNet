"""Write a pseudocode comment."""

from idasrv.api import _ops_hexrays
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="hexrays.comment_set",
    group="hexrays",
    summary="Write a pseudocode comment.",
    description="Sets or clears a user comment and saves it to the database.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "comment_ea": {"type": ["integer", "string"], "description": "Pseudocode comment location. Defaults to the function entry."},
            "itp": {"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "Hex-Rays ITP comment position. Defaults to ITP_SEMI."},
            "comment": {"type": "string", "description": "Pseudocode comment. An empty string clears it."},
        },
        "required": ["ea", "comment"],
    },
    handler=_ops_hexrays.comment_set,
    returns=RESULT_DESCRIPTIONS["hexrays.comment_set"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
