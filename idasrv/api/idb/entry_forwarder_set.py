"""Set an entry forwarder."""

from idasrv.api import _ops_idb
from idasrv.api.base import MethodSpec
from idasrv.errors import TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="idb.entry_forwarder_set",
    group="idb",
    summary="Set an entry forwarder.",
    description="Changes the forwarding name on an entry ordinal.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ordinal": {"type": ["integer", "string"], "minimum": 0, "maximum": 18446744073709551615},
            "forwarder": {"type": "string", "description": "Forwarding target.", "default": ""},
            "flags": {"type": "integer", "minimum": 0, "maximum": 4294967295, "default": 0},
        },
        "required": ["ordinal"],
    },
    handler=_ops_idb.entry_forwarder_set,
    returns=RESULT_DESCRIPTIONS["idb.entry_forwarder_set"],
    errors=(TIMEOUT,),
)
