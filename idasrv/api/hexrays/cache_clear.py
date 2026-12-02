"""Clear the decompilation cache."""

from idasrv.api import _ops_hexrays
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="hexrays.cache_clear",
    group="hexrays",
    summary="Clear the decompilation cache.",
    description="Flushes all cached Hex-Rays decompilation results.",
    kind="sync",
    params={
        "type": "object",
        "properties": {},
    },
    handler=_ops_hexrays.cache_clear,
    returns=RESULT_DESCRIPTIONS["hexrays.cache_clear"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
