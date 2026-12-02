"""Remove a cross-reference."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.xref_delete",
    group="idb",
    summary="Remove a cross-reference.",
    description="Removes the matching reference. For code references, expand lets IDA schedule deletion of an unreferenced target instruction.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "from": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "to": {"type": ["integer", "string"], "description": "Address as an integer or a hexadecimal string."},
            "kind": {"type": "string", "enum": ["code", "data"], "default": "code"},
            "expand": {"type": "boolean", "default": False},
        },
        "required": ["from", "to"],
    },
    handler=_ops_idb.xref_delete,
    returns=RESULT_DESCRIPTIONS["idb.xref_delete"],
    errors=(TIMEOUT,),
)
