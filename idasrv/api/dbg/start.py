"""Start a debuggee and wait for process_start."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec, submit_job
from idasrv.util import get_bool, get_str, parse_timeout_ms


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    timeout_ms = parse_timeout_ms(params, default=60000, maximum=3_600_000)
    path = get_str(params, "path", default=None, allow_empty=True) or None
    args = get_str(params, "args", default=None, allow_empty=True) or None
    sdir = get_str(params, "sdir", default=None, allow_empty=True) or None
    debugger = get_str(params, "debugger", default="linux")
    remote = get_bool(params, "remote", default=False)
    assert debugger is not None

    def runner(job: Any) -> dict[str, Any]:
        return ctx.dbg.job_start(
            path=path,
            args=args,
            sdir=sdir,
            debugger=debugger,
            remote=remote,
            timeout_ms=timeout_ms,
            job=job,
        )

    return submit_job(ctx, "dbg.start", runner, params, timeout_ms=timeout_ms)


METHOD = MethodSpec(
    name="dbg.start",
    group="dbg",
    summary="Start a debuggee, returning a job that completes on process_start.",
    kind="job",
    params={
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "args": {"type": "string"},
            "sdir": {"type": "string"},
            "debugger": {"type": "string", "default": "linux"},
            "remote": {"type": "boolean", "default": False},
            "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 3600000},
            "wait": {"type": "boolean", "default": False},
            "wait_timeout_ms": {"type": "integer", "minimum": 1, "maximum": 3600000},
        },
    },
    handler=handle,
)
