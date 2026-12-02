"""Delete an enum member."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.enum_member_delete",
    group="types",
    summary="Delete an enum member.",
    description="Selects an enum member by name or index and removes it.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
            "index": {"type": "integer", "minimum": 0, "maximum": 4294967295},
            "member": {"type": "string", "description": "Existing member name.", "minLength": 1},
        },
        "required": ["name"],
        "oneOf": [{"required": ["index"]}, {"required": ["member"]}],
    },
    handler=_ops_types.enum_member_delete,
    returns=RESULT_DESCRIPTIONS["types.enum_member_delete"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
