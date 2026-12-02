"""Search for an immediate value."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.search_imm",
    group="idb",
    summary="Search for an immediate value.",
    description="Uses IDA operand search and filters matched addresses before paging.",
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
            "value": {"type": ["integer", "string"], "minimum": 0, "maximum": 18446744073709551615},
            "sflag": {"type": "integer", "minimum": 0, "maximum": 2147483647},
        },
        "required": ["start", "value"],
        "not": {"required": ["end", "size"]},
    },
    handler=_ops_idb.search_imm,
    returns=RESULT_DESCRIPTIONS["idb.search_imm"],
    errors=(TIMEOUT,),
)
