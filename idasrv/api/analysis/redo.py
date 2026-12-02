"""Redo the last undone action."""

from idasrv.api import _ops_analysis
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="analysis.redo",
    group="analysis",
    summary="Redo the last undone action.",
    description="Asks IDA to apply the next available redo record.",
    kind="sync",
    params={
        "type": "object",
        "properties": {},
    },
    handler=_ops_analysis.redo,
    returns=RESULT_DESCRIPTIONS["analysis.redo"],
    errors=(TIMEOUT,),
)
