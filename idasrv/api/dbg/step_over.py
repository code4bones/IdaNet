"""Step over one instruction."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec, submit_job
from idasrv.util import parse_timeout_ms


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    timeout_ms = parse_timeout_ms(params, default=30000, maximum=3_600_000)

    def runner(job: Any) -> dict[str, Any]:
        return ctx.dbg.job_step_over(timeout_ms=timeout_ms, job=job)

    return submit_job(ctx, "dbg.step_over", runner, params, timeout_ms=timeout_ms)


METHOD = MethodSpec(
    name="dbg.step_over",
    group="dbg",
    summary="Step over one instruction and wait for the resulting stop event.",
    kind="job",
    params={
        "type": "object",
        "properties": {
            "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 3600000},
            "wait": {"type": "boolean", "default": False},
            "wait_timeout_ms": {"type": "integer", "minimum": 1, "maximum": 3600000},
        },
    },
    handler=handle,
)
