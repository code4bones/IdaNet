"""Add a cross-reference."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.xref_add",
    group="idb",
    summary="Add a cross-reference.",
    description="Creates a code or data reference. User references survive reanalysis.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "from": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "to": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "kind": {"type": "string", "enum": ["code", "data"], "default": "code"},
            "type": {"type": "integer", "minimum": 0, "maximum": 255},
            "user": {"type": "boolean", "default": True},
        },
        "required": ["from", "to"],
    },
    handler=_ops_idb.xref_add,
    returns=RESULT_DESCRIPTIONS["idb.xref_add"],
    errors=(TIMEOUT,),
)
