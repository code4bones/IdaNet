"""List entry points."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.entries",
    group="idb",
    summary="List entry points.",
    description="Returns exports and entry points with optional name or address filters.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "offset": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 10000, "default": 1000},
            "address_regex": {"type": "string", "description": "Case-insensitive regex searched against hexadecimal addresses."},
            "name_regex": {"type": "string", "description": "Case-insensitive regex searched against names."},
        },
    },
    handler=_ops_idb.entries,
    returns=RESULT_DESCRIPTIONS["idb.entries"],
    errors=(TIMEOUT,),
)
