"""Remove a loaded type library."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.til_delete",
    group="types",
    summary="Remove a loaded type library.",
    description="Unloads the named base TIL from the database.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
        },
        "required": ["name"],
    },
    handler=_ops_types.til_delete,
    returns=RESULT_DESCRIPTIONS["types.til_delete"],
    errors=(TIMEOUT,),
)
