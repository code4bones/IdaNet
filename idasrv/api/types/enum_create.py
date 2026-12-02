"""Create a local enum."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.enum_create",
    group="types",
    summary="Create a local enum.",
    description="Creates an empty enum with optional width, sign, bitmask and display settings.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
            "replace": {"type": "boolean", "default": False, "description": "Replace an existing local type of the same name."},
            "width": {"type": "integer", "enum": [0, 1, 2, 4, 8, 16, 32, 64], "description": "Width of the base type in bytes. Zero leaves it unspecified."},
            "signed": {"type": "boolean", "description": "Use a signed base type."},
            "bitmask": {"type": "boolean", "description": "Treat the enum as a bitmask."},
            "radix": {"type": "integer", "enum": [1, 2, 4, 8, 10, 16], "description": "Radix for member values. One displays characters."},
            "display_signed": {"type": "boolean", "description": "Display values with a sign."},
        },
        "required": ["name"],
    },
    handler=_ops_types.enum_create,
    returns=RESULT_DESCRIPTIONS["types.enum_create"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
