"""Save the current database."""

from idasrv.api import _ops_analysis
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="analysis.save",
    group="analysis",
    summary="Save the current database.",
    description="Saves the database to the current path or a supplied output path.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "Output database path. Omit to use the current IDB."},
            "flags": {"type": "integer", "minimum": -1, "maximum": 2147483647, "default": -1},
        },
    },
    handler=_ops_analysis.save,
    returns=RESULT_DESCRIPTIONS["analysis.save"],
    errors=(TIMEOUT,),
)
