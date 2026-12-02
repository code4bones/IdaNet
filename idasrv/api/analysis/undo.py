"""Undo the last database action."""

from idasrv.api import _ops_analysis
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="analysis.undo",
    group="analysis",
    summary="Undo the last database action.",
    description="Asks IDA to apply the next available undo record.",
    kind="sync",
    params={
        "type": "object",
        "properties": {},
    },
    handler=_ops_analysis.undo,
    returns=RESULT_DESCRIPTIONS["analysis.undo"],
    errors=(TIMEOUT,),
)
