"""Assign a unique address name."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.name_force",
    group="idb",
    summary="Assign a unique address name.",
    description="Assigns the requested name and lets IDA add a suffix to resolve collisions.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "name": {"type": "string", "description": "Symbol name.", "minLength": 1},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295, "default": 0},
        },
        "required": ["ea", "name"],
    },
    handler=_ops_idb.name_force,
    returns=RESULT_DESCRIPTIONS["idb.name_force"],
    errors=(TIMEOUT,),
)
