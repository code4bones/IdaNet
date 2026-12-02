"""Drain the autoanalysis queues."""

from idasrv.api import _ops_analysis
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="analysis.auto_wait",
    group="analysis",
    summary="Drain the autoanalysis queues.",
    description="Processes all queued work and waits synchronously for it to finish.",
    kind="sync",
    params={
        "type": "object",
        "properties": {},
    },
    handler=_ops_analysis.auto_wait,
    returns=RESULT_DESCRIPTIONS["analysis.auto_wait"],
    errors=(TIMEOUT,),
)
