"""Rename an entry point."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.entry_rename",
    group="idb",
    summary="Rename an entry point.",
    description="Changes the name associated with an entry ordinal.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ordinal": {"type": ["integer", "string"], "minimum": 0, "maximum": 18446744073709551615},
            "name": {"type": "string", "description": "Symbol name.", "minLength": 1},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295, "default": 0},
        },
        "required": ["ordinal", "name"],
    },
    handler=_ops_idb.entry_rename,
    returns=RESULT_DESCRIPTIONS["idb.entry_rename"],
    errors=(TIMEOUT,),
)
