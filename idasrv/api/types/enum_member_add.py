"""Add an enum member."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.enum_member_add",
    group="types",
    summary="Add an enum member.",
    description="Adds an enum constant with a value, optional mask and optional comment.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
            "member": {"type": "string", "description": "Member name.", "minLength": 1},
            "value": {"type": ["integer", "string"], "description": "Signed or unsigned 64-bit member value. Accepts a hexadecimal string."},
            "mask": {"type": ["integer", "string"], "minimum": 0, "maximum": 18446744073709551615, "description": "Bitmask group for this member."},
            "comment": {"type": "string", "description": "Comment. An empty string clears it."},
        },
        "required": ["name", "member", "value"],
    },
    handler=_ops_types.enum_member_add,
    returns=RESULT_DESCRIPTIONS["types.enum_member_add"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
