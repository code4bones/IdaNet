"""Read a job ticket."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import get_str


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    job_id = get_str(params, "job_id", required=True)
    assert job_id is not None
    return ctx.jobs.status(job_id)


METHOD = MethodSpec(
    name="jobs.status",
    group="jobs",
    summary="Return the current state, progress and result handle of a job.",
    kind="sync",
    params={
        "type": "object",
        "properties": {"job_id": {"type": "string"}},
        "required": ["job_id"],
    },
    handler=handle,
)
