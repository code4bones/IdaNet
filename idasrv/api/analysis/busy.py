"""Read database busy state."""

from idasrv.api import _ops_analysis
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="analysis.busy",
    group="analysis",
    summary="Read database busy state.",
    description="Checks whether IDA reports that the database is busy.",
    kind="sync",
    params={
        "type": "object",
        "properties": {},
    },
    handler=_ops_analysis.busy,
    returns=RESULT_DESCRIPTIONS["analysis.busy"],
    errors=(TIMEOUT,),
)
