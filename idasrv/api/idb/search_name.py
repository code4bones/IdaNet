"""List matching database names."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.search_name",
    group="idb",
    summary="List matching database names.",
    description="Searches the IDA name list and filters by name or address before paging.",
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
    handler=_ops_idb.search_name,
    returns=RESULT_DESCRIPTIONS["idb.search_name"],
    errors=(TIMEOUT,),
)
