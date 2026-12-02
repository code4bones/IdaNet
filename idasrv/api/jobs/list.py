"""List recent job tickets."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.errors import invalid_params
from idasrv.util import get_int, get_regex, get_str

STATES = {"accepted", "queued", "running", "succeeded", "failed", "cancelled", "timeout"}


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    state = get_str(params, "state", default=None)
    if state is not None and state not in STATES:
        raise invalid_params("unknown job state %r" % state, "state")
    limit = get_int(params, "limit", default=100, minimum=1, maximum=1000)
    method_regex = get_regex(params, "method_regex")
    assert limit is not None
    return ctx.jobs.list(state=state, method_regex=method_regex, limit=limit)


METHOD = MethodSpec(
    name="jobs.list",
    group="jobs",
    summary="List recent jobs, optionally filtered by state or method regex.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "state": {"type": "string"},
            "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
            "method_regex": {"type": "string"},
        },
    },
    handler=handle,
)
