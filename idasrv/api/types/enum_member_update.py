"""Edit an enum member."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.enum_member_update",
    group="types",
    summary="Edit an enum member.",
    description="Updates the member name, value, bitmask group or comment.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
            "index": {"type": "integer", "minimum": 0, "maximum": 4294967295},
            "member": {"type": "string", "description": "Existing member name.", "minLength": 1},
            "new_name": {"type": "string", "description": "Replacement member name.", "minLength": 1},
            "value": {"type": ["integer", "string"], "description": "Signed or unsigned 64-bit member value. Accepts a hexadecimal string."},
            "mask": {"type": ["integer", "string"], "minimum": 0, "maximum": 18446744073709551615, "description": "Bitmask group for this member."},
            "comment": {"type": "string", "description": "Comment. An empty string clears it."},
        },
        "required": ["name"],
        "allOf": [{"oneOf": [{"required": ["index"]}, {"required": ["member"]}]}, {"anyOf": [{"required": ["new_name"]}, {"required": ["value"]}, {"required": ["mask"]}, {"required": ["comment"]}]}],
    },
    handler=_ops_types.enum_member_update,
    returns=RESULT_DESCRIPTIONS["types.enum_member_update"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
