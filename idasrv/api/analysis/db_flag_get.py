"""Read a database flag."""

from idasrv.api import _ops_analysis
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="analysis.db_flag_get",
    group="analysis",
    summary="Read a database flag.",
    description="Returns the current state of an IDA database flag.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "flag": {"type": "integer", "minimum": 1, "maximum": 2147483647},
        },
        "required": ["flag"],
    },
    handler=_ops_analysis.db_flag_get,
    returns=RESULT_DESCRIPTIONS["analysis.db_flag_get"],
    errors=(TIMEOUT,),
)
