"""Search the IDA listing."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.search_text",
    group="idb",
    summary="Search the IDA listing.",
    description="Searches rendered listing text with optional IDA search flags.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "start": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "end": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "size": {"type": "integer", "minimum": 1, "maximum": 16777216},
            "offset": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 10000, "default": 100},
            "address_regex": {"type": "string", "description": "Case-insensitive regex searched against hexadecimal addresses."},
            "text": {"type": "string", "description": "Listing text to find.", "minLength": 1},
            "y": {"type": "integer", "minimum": 0, "maximum": 2147483647, "default": 0},
            "x": {"type": "integer", "minimum": 0, "maximum": 2147483647, "default": 0},
            "sflag": {"type": "integer", "minimum": 0, "maximum": 2147483647},
        },
        "required": ["start", "text"],
        "not": {"required": ["end", "size"]},
    },
    handler=_ops_idb.search_text,
    returns=RESULT_DESCRIPTIONS["idb.search_text"],
    errors=(TIMEOUT,),
)
