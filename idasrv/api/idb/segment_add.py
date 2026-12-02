"""Add a database segment."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.segment_add",
    group="idb",
    summary="Add a database segment.",
    description="Adds a segment over an unused half-open address range.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "start": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "end": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "name": {"type": "string", "description": "Symbol name.", "minLength": 1},
            "class": {"type": "string", "description": "IDA segment class.", "default": "DATA"},
            "paragraph": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "flags": {"type": "integer", "minimum": 0, "maximum": 2147483647, "default": 0},
        },
        "required": ["start", "end", "name"],
    },
    handler=_ops_idb.segment_add,
    returns=RESULT_DESCRIPTIONS["idb.segment_add"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
