"""Delete a named local type."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.delete",
    group="types",
    summary="Delete a named local type.",
    description="Removes the specified type from Local Types.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
        },
        "required": ["name"],
    },
    handler=_ops_types.delete,
    returns=RESULT_DESCRIPTIONS["types.delete"],
    errors=(TIMEOUT,),
)
