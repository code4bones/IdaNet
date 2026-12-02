"""List loaded type libraries."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.til_list",
    group="types",
    summary="List loaded type libraries.",
    description="Lists Local Types and its base libraries with optional regex filters before pagination.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "offset": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 10000, "default": 1000},
            "name_regex": {"type": "string", "description": "Case-insensitive regex searched against names."},
            "description_regex": {"type": "string", "description": "Case-insensitive regex searched against type library descriptions."},
        },
    },
    handler=_ops_types.til_list,
    returns=RESULT_DESCRIPTIONS["types.til_list"],
    errors=(TIMEOUT,),
)
