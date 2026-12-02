"""Add a structure or union member."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.member_add",
    group="types",
    summary="Add a structure or union member.",
    description="Appends by default. Supply an explicit bit offset to place the member at a chosen location.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
            "member": {"type": "string", "description": "Member name.", "minLength": 1},
            "decl": {"type": "string", "description": "C type declaration.", "minLength": 1},
            "offset_bits": {"type": ["integer", "string"], "minimum": 0, "maximum": 18446744073709551615, "description": "Member offset in bits."},
            "comment": {"type": "string", "description": "Comment. An empty string clears it."},
        },
        "required": ["name", "member", "decl"],
    },
    handler=_ops_types.member_add,
    returns=RESULT_DESCRIPTIONS["types.member_add"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
