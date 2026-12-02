"""Enumerate debuggee threads."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import filter_rows, get_regex


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name_regex = get_regex(params, "name_regex")
    result = ctx.dbg.threads()
    rows = filter_rows(result.get("threads", []), name=name_regex)
    result = dict(result)
    result["threads"] = rows
    result["count"] = len(rows)
    return result


METHOD = MethodSpec(
    name="dbg.threads",
    group="dbg",
    summary="List debuggee threads and the current thread, with optional regex name filtering.",
    kind="sync",
    params={"type": "object", "properties": {"name_regex": {"type": "string"}}},
    handler=handle,
)
