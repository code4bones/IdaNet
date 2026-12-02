"""Create a database undo point."""

from idasrv.api import _ops_analysis
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="analysis.undo_point",
    group="analysis",
    summary="Create a database undo point.",
    description="Creates an undo restore point with a label.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "label": {"type": "string", "description": "Undo action label.", "default": "IdaNet"},
        },
    },
    handler=_ops_analysis.undo_point,
    returns=RESULT_DESCRIPTIONS["analysis.undo_point"],
    errors=(TIMEOUT,),
)
