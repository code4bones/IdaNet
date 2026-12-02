"""Edit database segment attributes."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.segment_update",
    group="idb",
    summary="Edit database segment attributes.",
    description="Updates bounds or metadata of the segment containing ea. Bitness changes can clear item definitions, comments and names.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "start": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "end": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "name": {"type": "string", "description": "Symbol name.", "minLength": 1},
            "class": {"type": "string", "description": "Segment class."},
            "bitness": {"type": "integer", "minimum": 0, "maximum": 2},
            "perm": {"type": "integer", "minimum": 0, "maximum": 7},
            "flags": {"type": "integer", "minimum": 0, "maximum": 2147483647},
        },
        "required": ["ea"],
        "anyOf": [{"required": ["start"]}, {"required": ["end"]}, {"required": ["name"]}, {"required": ["class"]}, {"required": ["bitness"]}, {"required": ["perm"]}],
    },
    handler=_ops_idb.segment_update,
    returns=RESULT_DESCRIPTIONS["idb.segment_update"],
    errors=(REQUEST_REJECTED, TIMEOUT),
)
