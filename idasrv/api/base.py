"""Method specification and shared job submission helper."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

Handler = Callable[[Any, dict[str, Any]], Any]


@dataclass(frozen=True)
class MethodSpec:
    name: str
    group: str
    summary: str
    handler: Handler
    params: Mapping[str, Any] = field(default_factory=dict)
    kind: str = "sync"  # "sync" or "job"
    description: str = ""
    returns: Any = None
    errors: tuple[int, ...] = ()
    supports_defer: bool = False

    def parameter_schema(self) -> dict[str, Any]:
        schema = dict(self.params)
        if self.supports_defer:
            schema["properties"] = {
                **schema.get("properties", {}),
                "defer": {
                    "type": "boolean",
                    "default": False,
                    "description": "Queue the read and return a job ticket. Fetch the result with jobs.result.",
                },
            }
        return schema

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "group": self.group,
            "summary": self.summary,
            "kind": self.kind,
            "supports_defer": self.supports_defer,
            "params": self.parameter_schema(),
        }


def submit_job(
    ctx: Any,
    method: str,
    runner: Callable[[Any], Any],
    params: dict[str, Any],
    *,
    timeout_ms: int = 30000,
) -> dict[str, Any]:
    record = ctx.jobs.submit(method, runner)
    if not bool(params.get("wait", False)):
        return record
    wait_timeout = params.get("wait_timeout_ms", timeout_ms)
    try:
        wait_timeout = int(wait_timeout)
    except Exception:
        wait_timeout = timeout_ms
    return ctx.jobs.wait(record["job_id"], timeout_ms=wait_timeout)

