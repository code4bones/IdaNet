"""Return the result of a finished job."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import get_str


def handle(ctx: Any, params: dict[str, Any]) -> Any:
    job_id = get_str(params, "job_id", required=True)
    assert job_id is not None
    return ctx.jobs.result(job_id)


METHOD = MethodSpec(
    name="jobs.result",
    group="jobs",
    summary="Return a completed job result or raise its terminal error.",
    kind="sync",
    params={
        "type": "object",
        "properties": {"job_id": {"type": "string"}},
        "required": ["job_id"],
    },
    handler=handle,
)
