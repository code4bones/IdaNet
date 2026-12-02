"""Flush database buffers."""

from idasrv.api import _ops_analysis
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="analysis.flush",
    group="analysis",
    summary="Flush database buffers.",
    description="Writes buffered database changes to disk.",
    kind="sync",
    params={
        "type": "object",
        "properties": {},
    },
    handler=_ops_analysis.flush,
    returns=RESULT_DESCRIPTIONS["analysis.flush"],
    errors=(TIMEOUT,),
)
