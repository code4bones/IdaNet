"""Invalidate one cached function."""

from idasrv.api import _ops_hexrays
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="hexrays.cache_invalidate",
    group="hexrays",
    summary="Invalidate one cached function.",
    description="Drops the cached result for the containing function and optionally closes its pseudocode windows.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "close_views": {"type": "boolean", "default": False},
        },
        "required": ["ea"],
    },
    handler=_ops_hexrays.cache_invalidate,
    returns=RESULT_DESCRIPTIONS["hexrays.cache_invalidate"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
