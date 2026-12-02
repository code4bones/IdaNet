"""Error types shared by transport, jobs and API handlers."""

from __future__ import annotations

from typing import Any


PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

INSTANCE_MISMATCH = -32004
DEBUGGER_NOT_LOADED = -32010
PROCESS_NOT_SUSPENDED = -32011
DEBUGGER_BUSY = -32012
TIMEOUT = -32013
REQUEST_REJECTED = -32014

JOB_NOT_FOUND = -32020
JOB_NOT_FINISHED = -32021
JOB_CANCELLED = -32022
SHUTTING_DOWN = -32023


class RpcError(Exception):
    """An error that is safe to return as a JSON-RPC error object."""

    def __init__(
        self,
        code: int,
        message: str,
        data: Any = None,
        *,
        http_status: int = 200,
    ) -> None:
        super().__init__(message)
        self.code = int(code)
        self.message = str(message)
        self.data = data
        self.http_status = int(http_status)

    def as_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            result["data"] = self.data
        return result


class JobCancelled(Exception):
    """Internal signal used when a job's cancellation event is raised."""


def invalid_params(message: str, field: str | None = None) -> RpcError:
    data = {"field": field} if field else None
    return RpcError(INVALID_PARAMS, message, data)

