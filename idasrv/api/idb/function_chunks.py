"""List function chunks."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.function_chunks",
    group="idb",
    summary="List function chunks.",
    description="Lists the entry chunk and tails with an optional address filter before pagination.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "offset": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 10000, "default": 1000},
            "address_regex": {"type": "string", "description": "Case-insensitive regex searched against hexadecimal addresses."},
        },
        "required": ["ea"],
    },
    handler=_ops_idb.function_chunks,
    returns=RESULT_DESCRIPTIONS["idb.function_chunks"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
