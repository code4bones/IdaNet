"""Demangle a symbol."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.name_demangle",
    group="idb",
    summary="Demangle a symbol.",
    description="Demangles a supplied name or looks up the symbol at ea. A supplied name takes precedence.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "name": {"type": "string", "description": "Symbol name.", "minLength": 1},
            "disable_mask": {"type": "integer", "minimum": 0, "maximum": 4294967295, "default": 0},
            "demreq": {"type": "integer", "minimum": 0, "maximum": 4294967295, "default": 0},
        },
        "anyOf": [{"required": ["ea"]}, {"required": ["name"]}],
    },
    handler=_ops_idb.name_demangle,
    returns=RESULT_DESCRIPTIONS["idb.name_demangle"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
