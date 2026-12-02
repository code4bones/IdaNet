"""Inspect a TIL file."""

from idasrv.api import _ops_types
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="types.til_load",
    group="types",
    summary="Inspect a TIL file.",
    description="Loads a TIL temporarily and reports its metadata.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Name of a type or type library.", "minLength": 1},
            "directory": {"type": "string", "description": "Type library directory."},
        },
        "required": ["name"],
    },
    handler=_ops_types.til_load,
    returns=RESULT_DESCRIPTIONS["types.til_load"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
