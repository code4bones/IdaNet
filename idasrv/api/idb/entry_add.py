"""Add an entry point."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.entry_add",
    group="idb",
    summary="Add an entry point.",
    description="Registers an entry at ea. Omit ordinal to allocate the next unused ordinal.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "name": {"type": "string", "description": "Symbol name.", "minLength": 1},
            "ordinal": {"type": ["integer", "string"], "minimum": 0, "maximum": 18446744073709551615},
            "makecode": {"type": "boolean", "default": True},
        },
        "required": ["ea", "name"],
    },
    handler=_ops_idb.entry_add,
    returns=RESULT_DESCRIPTIONS["idb.entry_add"],
    errors=(TIMEOUT,),
)
