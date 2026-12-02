"""Check Hex-Rays availability."""

from idasrv.api import _ops_hexrays
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="hexrays.status",
    group="hexrays",
    summary="Check Hex-Rays availability.",
    description="Reports whether the decompiler can be initialized and returns its version if present.",
    kind="sync",
    params={
        "type": "object",
        "properties": {},
    },
    handler=_ops_hexrays.status,
    returns=RESULT_DESCRIPTIONS["hexrays.status"],
    errors=(TIMEOUT,),
)
