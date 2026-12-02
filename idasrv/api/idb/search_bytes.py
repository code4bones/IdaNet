"""Search for a byte pattern."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.search_bytes",
    group="idb",
    summary="Search for a byte pattern.",
    description="Uses IDA binary pattern syntax and filters matched addresses before paging.",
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
            "pattern": {"type": "string", "description": "IDA binary pattern, for example 90 ?? C3.", "minLength": 1},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295},
        },
        "required": ["start", "pattern"],
        "not": {"required": ["end", "size"]},
    },
    handler=_ops_idb.search_bytes,
    returns=RESULT_DESCRIPTIONS["idb.search_bytes"],
    errors=(TIMEOUT,),
)
