"""Drain autoanalysis in a range."""

from idasrv.api import _ops_analysis
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="analysis.auto_wait_range",
    group="analysis",
    summary="Drain autoanalysis in a range.",
    description="Waits for queued work over the supplied half-open address range.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "start": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "end": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
        },
        "required": ["start", "end"],
    },
    handler=_ops_analysis.auto_wait_range,
    returns=RESULT_DESCRIPTIONS["analysis.auto_wait_range"],
    errors=(TIMEOUT,),
)
