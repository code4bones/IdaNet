"""Write a type library to disk."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.til_store",
    group="types",
    summary="Write a type library to disk.",
    description=(
        "Compacts and saves the selected loaded library to a TIL file. "
        "Use types.til_load to inspect a file exported from Local Types."
    ),
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
            "directory": {"type": "string", "description": "Type library directory."},
            "library": {"type": "string", "description": "Loaded library name. Omit for Local Types."},
        },
        "required": ["name"],
    },
    handler=_ops_types.til_store,
    returns=RESULT_DESCRIPTIONS["types.til_store"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
