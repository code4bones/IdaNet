"""Schedule and finish analysis over a range."""

from idasrv.api import _ops_analysis
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="analysis.plan_and_wait",
    group="analysis",
    summary="Schedule and finish analysis over a range.",
    description="Analyzes the supplied half-open range and optionally performs the final analysis pass.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "start": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "end": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "final_pass": {"type": "boolean", "default": True},
        },
        "required": ["start", "end"],
    },
    handler=_ops_analysis.plan_and_wait,
    returns=RESULT_DESCRIPTIONS["analysis.plan_and_wait"],
    errors=(TIMEOUT,),
)
