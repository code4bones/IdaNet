"""Read or edit the function frame."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.function_frame",
    group="idb",
    summary="Read or edit the function frame.",
    description="Reads the frame by default. Supply sizes to create or resize it, or delete=true to remove it.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "locals_size": {"type": "integer", "minimum": 0, "maximum": 2147483647},
            "saved_regs_size": {"type": "integer", "minimum": 0, "maximum": 65535},
            "args_size": {"type": "integer", "minimum": 0, "maximum": 2147483647},
            "delete": {"type": "boolean", "default": False},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.function_frame,
    returns=RESULT_DESCRIPTIONS["idb.function_frame"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
