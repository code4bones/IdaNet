"""Search for a literal string."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.search_string",
    group="idb",
    summary="Search for a literal string.",
    description="Searches encoded bytes for a literal string and filters match addresses before paging.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "start": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "end": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "size": {"type": "integer", "minimum": 1, "maximum": 16777216},
            "offset": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 10000, "default": 100},
            "address_regex": {"type": "string", "description": "Case-insensitive regex searched against hexadecimal addresses."},
            "text": {"type": "string", "description": "Literal text to find.", "minLength": 1},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295},
        },
        "required": ["start", "text"],
        "not": {"required": ["end", "size"]},
    },
    handler=_ops_idb.search_string,
    returns=RESULT_DESCRIPTIONS["idb.search_string"],
    errors=(TIMEOUT,),
)
