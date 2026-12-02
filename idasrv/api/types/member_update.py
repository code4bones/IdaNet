"""Edit a structure or union member."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.member_update",
    group="types",
    summary="Edit a structure or union member.",
    description="Selects a member by name or index and updates its name, type or comment.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
            "index": {"type": "integer", "minimum": 0, "maximum": 4294967295},
            "member": {"type": "string", "description": "Existing member name.", "minLength": 1},
            "new_name": {"type": "string", "description": "Replacement member name.", "minLength": 1},
            "decl": {"type": "string", "description": "C type declaration.", "minLength": 1},
            "comment": {"type": "string", "description": "Comment. An empty string clears it."},
        },
        "required": ["name"],
        "allOf": [{"oneOf": [{"required": ["index"]}, {"required": ["member"]}]}, {"anyOf": [{"required": ["new_name"]}, {"required": ["decl"]}, {"required": ["comment"]}]}],
    },
    handler=_ops_types.member_update,
    returns=RESULT_DESCRIPTIONS["types.member_update"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
