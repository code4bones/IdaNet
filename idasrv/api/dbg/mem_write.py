"""Write debuggee memory."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.errors import invalid_params
from idasrv.util import b64decode, get_address, get_str


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params, "ea", required=True)
    assert ea is not None
    data_b64 = get_str(params, "data", default=None, allow_empty=True)
    data_hex = get_str(params, "data_hex", default=None, allow_empty=True)
    if data_b64 and data_hex:
        raise invalid_params("pass either data or data_hex, not both", "data")
    if data_b64:
        raw = b64decode(data_b64, "data")
    elif data_hex:
        try:
            raw = bytes.fromhex(data_hex)
        except ValueError as exc:
            raise invalid_params("data_hex must be valid hexadecimal: %s" % exc, "data_hex") from exc
    else:
        raise invalid_params("missing required parameter 'data' or 'data_hex'", "data")
    return ctx.dbg.write_memory(ea, raw)


METHOD = MethodSpec(
    name="dbg.mem_write",
    group="dbg",
    summary="Write up to 16 MiB to debuggee memory using base64 or hexadecimal input.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"]},
            "data": {"type": "string", "description": "base64 bytes"},
            "data_hex": {"type": "string", "description": "hex bytes"},
        },
        "required": ["ea"],
        "oneOf": [{"required": ["data"]}, {"required": ["data_hex"]}],
    },
    handler=handle,
)
