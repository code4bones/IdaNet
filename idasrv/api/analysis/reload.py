"""Reload input bytes into the database."""

from idasrv.api import _ops_analysis
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="analysis.reload",
    group="analysis",
    summary="Reload input bytes into the database.",
    description="Overwrites input bytes from the supplied file. Requires an explicit path and remote setting.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "Input file path.", "minLength": 1},
            "is_remote": {"type": "boolean", "description": "Read from the remote debugger server."},
        },
        "required": ["path", "is_remote"],
    },
    handler=_ops_analysis.reload,
    returns=RESULT_DESCRIPTIONS["analysis.reload"],
    errors=(TIMEOUT,),
)
