"""Apply a type to an address."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.apply",
    group="types",
    summary="Apply a type to an address.",
    description="Parses a declaration or resolves a name, then asks IDA to apply the type and update the database item.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "decl": {"type": "string", "description": "C type declaration.", "minLength": 1},
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295},
        },
        "required": ["ea"],
        "oneOf": [{"required": ["decl"]}, {"required": ["name"]}],
    },
    handler=_ops_types.apply,
    returns=RESULT_DESCRIPTIONS["types.apply"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
