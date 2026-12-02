"""Read a named or numbered type."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.get",
    group="types",
    summary="Read a named or numbered type.",
    description="Looks up one type by name or ordinal in a selected library.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
            "ordinal": {"type": "integer", "minimum": 1, "maximum": 4294967295},
            "library": {"type": "string", "description": "Loaded library name. Omit for Local Types."},
        },
        "oneOf": [{"required": ["name"]}, {"required": ["ordinal"]}],
    },
    handler=_ops_types.get,
    returns=RESULT_DESCRIPTIONS["types.get"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
