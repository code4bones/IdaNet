"""Set or clear a database flag."""

from idasrv.api import _ops_analysis
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="analysis.db_flag_set",
    group="analysis",
    summary="Set or clear a database flag.",
    description="Sets a database flag to the supplied boolean.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "flag": {"type": "integer", "minimum": 1, "maximum": 2147483647},
            "enabled": {"type": "boolean"},
        },
        "required": ["flag", "enabled"],
    },
    handler=_ops_analysis.db_flag_set,
    returns=RESULT_DESCRIPTIONS["analysis.db_flag_set"],
    errors=(TIMEOUT,),
)
