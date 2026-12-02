"""Add a function."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.function_add",
    group="idb",
    summary="Add a function.",
    description="Creates a function at ea. Omit end to let IDA infer the exclusive end.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "end": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.function_add,
    returns=RESULT_DESCRIPTIONS["idb.function_add"],
    errors=(TIMEOUT,),
)
