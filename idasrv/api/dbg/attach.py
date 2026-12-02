"""Attach to a running process and wait for process_attach."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec, submit_job
from idasrv.util import get_bool, get_int, get_str, parse_timeout_ms


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    pid = get_int(params, "pid", required=True, minimum=1)
    event_id = get_int(params, "event_id", default=-1, minimum=-1)
    debugger = get_str(params, "debugger", default="linux")
    remote = get_bool(params, "remote", default=False)
    timeout_ms = parse_timeout_ms(params, default=60000, maximum=3_600_000)
    assert pid is not None and event_id is not None and debugger is not None

    def runner(job: Any) -> dict[str, Any]:
        return ctx.dbg.job_attach(
            pid=pid,
            event_id=event_id,
            debugger=debugger,
            remote=remote,
            timeout_ms=timeout_ms,
            job=job,
        )

    return submit_job(ctx, "dbg.attach", runner, params, timeout_ms=timeout_ms)


METHOD = MethodSpec(
    name="dbg.attach",
    group="dbg",
    summary="Attach to a running process, returning a job that completes on process_attach.",
    kind="job",
    params={
        "type": "object",
        "properties": {
            "pid": {"type": "integer", "minimum": 1},
            "event_id": {"type": "integer", "minimum": -1, "default": -1},
            "debugger": {"type": "string", "default": "linux"},
            "remote": {"type": "boolean", "default": False},
            "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 3600000},
            "wait": {"type": "boolean", "default": False},
            "wait_timeout_ms": {"type": "integer", "minimum": 1, "maximum": 3600000},
        },
        "required": ["pid"],
    },
    handler=handle,
)
