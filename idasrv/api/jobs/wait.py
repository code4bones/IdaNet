"""Wait for a job to finish."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import get_str, parse_timeout_ms


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    job_id = get_str(params, "job_id", required=True)
    assert job_id is not None
    timeout_ms = parse_timeout_ms(params, default=30000, maximum=3_600_000)
    return ctx.jobs.wait(job_id, timeout_ms=timeout_ms)


METHOD = MethodSpec(
    name="jobs.wait",
    group="jobs",
    summary="Wait up to timeout_ms for a job to reach a terminal state.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "job_id": {"type": "string"},
            "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 3600000},
        },
        "required": ["job_id"],
    },
    handler=handle,
)
