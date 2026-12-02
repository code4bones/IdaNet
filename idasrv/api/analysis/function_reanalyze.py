"""Schedule a function for reanalysis."""

from idasrv.api import _ops_analysis
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="analysis.function_reanalyze",
    group="analysis",
    summary="Schedule a function for reanalysis.",
    description="Queues analysis for the containing chunk, optionally scoped to a range and including tail parents.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "start": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "end": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "analyze_parents": {"type": "boolean", "default": True},
        },
        "required": ["ea"],
    },
    handler=_ops_analysis.function_reanalyze,
    returns=RESULT_DESCRIPTIONS["analysis.function_reanalyze"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
