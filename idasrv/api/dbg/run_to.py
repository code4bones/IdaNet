"""Run until an address is reached."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec, submit_job
from idasrv.util import get_address, parse_timeout_ms


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params, "ea", required=True)
    timeout_ms = parse_timeout_ms(params, default=30000, maximum=3_600_000)
    assert ea is not None

    def runner(job: Any) -> dict[str, Any]:
        return ctx.dbg.job_run_to(ea=ea, timeout_ms=timeout_ms, job=job)

    return submit_job(ctx, "dbg.run_to", runner, params, timeout_ms=timeout_ms)


METHOD = MethodSpec(
    name="dbg.run_to",
    group="dbg",
    summary="Run until the target address is reached; completes on run_to or a stop event.",
    kind="job",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"]},
            "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 3600000},
            "wait": {"type": "boolean", "default": False},
            "wait_timeout_ms": {"type": "integer", "minimum": 1, "maximum": 3600000},
        },
        "required": ["ea"],
    },
    handler=handle,
)
