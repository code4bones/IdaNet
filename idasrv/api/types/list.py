"""List named types."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.list",
    group="types",
    summary="List named types.",
    description="Lists types in a selected library and applies the filters before pagination.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "library": {"type": "string", "description": "Loaded library name. Omit for Local Types."},
            "offset": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 10000, "default": 1000},
            "name_regex": {"type": "string", "description": "Case-insensitive regex searched against names."},
            "kind_regex": {"type": "string", "description": "Case-insensitive regex searched against type kinds."},
            "decl_regex": {"type": "string", "description": "Case-insensitive regex searched against type declarations."},
        },
    },
    handler=_ops_types.list_types,
    returns=RESULT_DESCRIPTIONS["types.list"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
