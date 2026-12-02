"""Set the type stored at an address."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.set_at",
    group="types",
    summary="Set the type stored at an address.",
    description="Stores a parsed or named type on the address through ida_nalt.set_tinfo.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "decl": {"type": "string", "description": "C type declaration.", "minLength": 1},
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
        },
        "required": ["ea"],
        "oneOf": [{"required": ["decl"]}, {"required": ["name"]}],
    },
    handler=_ops_types.set_at,
    returns=RESULT_DESCRIPTIONS["types.set_at"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
