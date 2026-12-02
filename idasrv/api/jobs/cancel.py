"""Request cancellation of a job."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import get_str


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    job_id = get_str(params, "job_id", required=True)
    assert job_id is not None
    return ctx.jobs.cancel(job_id)


METHOD = MethodSpec(
    name="jobs.cancel",
    group="jobs",
    summary="Request job cancellation.",
    description=(
        "Cancels a queued job or requests cancellation of a running job. "
        "An in-progress IDA read can finish before its result is discarded. "
        "Running debugger jobs stop waiting for further debugger events."
    ),
    kind="sync",
    params={
        "type": "object",
        "properties": {"job_id": {"type": "string"}},
        "required": ["job_id"],
    },
    handler=handle,
)
