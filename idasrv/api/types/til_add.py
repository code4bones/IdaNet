"""Add a type library to the database."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.til_add",
    group="types",
    summary="Add a type library to the database.",
    description=(
        "Adds a compatible base TIL to the database so IDA can apply matching prototypes. "
        "IDA rejects base TILs with type ordinals."
    ),
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295, "default": 0},
        },
        "required": ["name"],
    },
    handler=_ops_types.til_add,
    returns=RESULT_DESCRIPTIONS["types.til_add"],
    errors=(TIMEOUT,),
)
