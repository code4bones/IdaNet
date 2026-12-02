"""Wait for the next debugger event without issuing a command."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec, submit_job
from idasrv.util import parse_event_list, parse_timeout_ms


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    from idasrv.debugger import STOP_EVENTS

    events = parse_event_list(params.get("events"), STOP_EVENTS)
    timeout_ms = parse_timeout_ms(params, default=60000, maximum=3_600_000)

    def runner(job: Any) -> dict[str, Any]:
        return ctx.dbg.job_wait(events=events, timeout_ms=timeout_ms, job=job)

    return submit_job(ctx, "dbg.wait", runner, params, timeout_ms=timeout_ms)


METHOD = MethodSpec(
    name="dbg.wait",
    group="dbg",
    summary="Wait for the next stop event without issuing an execution command.",
    kind="job",
    params={
        "type": "object",
        "properties": {
            "events": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Event kinds such as bpt, exception, suspend, step_into, run_to, process_exit.",
            },
            "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 3600000},
            "wait": {"type": "boolean", "default": False},
            "wait_timeout_ms": {"type": "integer", "minimum": 1, "maximum": 3600000},
        },
    },
    handler=handle,
)
