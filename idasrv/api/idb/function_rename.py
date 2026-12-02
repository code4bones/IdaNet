"""Rename a function."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.function_rename",
    group="idb",
    summary="Rename a function.",
    description="Renames the entry of the function containing ea. An empty name removes the user name.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "name": {"type": "string", "description": "New function name."},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295, "default": 0},
        },
        "required": ["ea", "name"],
    },
    handler=_ops_idb.function_rename,
    returns=RESULT_DESCRIPTIONS["idb.function_rename"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
