"""Create a local typedef."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.typedef",
    group="types",
    summary="Create a local typedef.",
    description="Parses a single C typedef declaration and stores it under the declared name.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "decl": {"type": "string", "description": "C type declaration.", "minLength": 1},
            "replace": {"type": "boolean", "default": False, "description": "Replace an existing local type of the same name."},
        },
        "required": ["decl"],
    },
    handler=_ops_types.typedef,
    returns=RESULT_DESCRIPTIONS["types.typedef"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
