"""Parse and store C declarations."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.declare",
    group="types",
    summary="Parse and store C declarations.",
    description="Parses inline declarations into Local Types. Successful declarations may be retained when later declarations fail.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "decl": {"type": "string", "description": "C type declaration.", "minLength": 1},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295, "default": 0},
        },
        "required": ["decl"],
    },
    handler=_ops_types.declare,
    returns=RESULT_DESCRIPTIONS["types.declare"],
    errors=(TIMEOUT,),
)
