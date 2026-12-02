"""Minimal JSON-RPC 2.0 dispatcher for the idasrv method registry."""

from __future__ import annotations

import json
import traceback
from typing import Any

from .errors import (
    INTERNAL_ERROR,
    INVALID_REQUEST,
    PARSE_ERROR,
    RpcError,
    invalid_params,
)
from .log import debug, debug_enabled


_LOG_VALUE_LIMIT = 2048


def _log_value(value: Any, limit: int = _LOG_VALUE_LIMIT) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, default=str, separators=(",", ":"))
    except Exception:
        text = repr(value)
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def _log_request(request: Any) -> None:
    if not debug_enabled():
        return
    if not isinstance(request, dict):
        debug("rpc <- invalid request %s" % _log_value(request, 256))
        return
    request_id = request.get("id", "-")
    method_name = request.get("method", "-")
    params = request.get("params", {})
    debug(
        "rpc <- id=%s method=%s params=%s"
        % (_log_value(request_id, 128), method_name, _log_value(params))
    )


def _log_ok(request_id: Any, method_name: Any) -> None:
    if not debug_enabled():
        return
    debug("rpc -> id=%s method=%s ok" % (_log_value(request_id, 128), method_name))


def _log_error(request_id: Any, method_name: Any, error: RpcError) -> None:
    if not debug_enabled():
        return
    debug(
        "rpc !! id=%s method=%s code=%s message=%s"
        % (_log_value(request_id, 128), method_name, error.code, error.message)
    )


def parse_json_payload(raw: bytes) -> Any:
    import json

    try:
        return json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise RpcError(PARSE_ERROR, "invalid JSON: %s" % exc, http_status=400)


def process_payload(ctx: Any, payload: Any) -> Any:
    if isinstance(payload, list):
        if not payload:
            return error_response(None, RpcError(INVALID_REQUEST, "empty batch"))
        if debug_enabled():
            debug("rpc <- batch size=%d" % len(payload))
        responses = []
        for item in payload:
            response = process_one(ctx, item, notification=_is_notification(item))
            if response is not None:
                responses.append(response)
        return responses or None
    return process_one(ctx, payload, notification=_is_notification(payload))


def process_one(ctx: Any, request: Any, *, notification: bool = False) -> Any:
    request_id = None
    method_name: Any = None
    _log_request(request)
    try:
        if not isinstance(request, dict):
            raise RpcError(INVALID_REQUEST, "request must be a JSON object")
        request_id = request.get("id")
        if "id" in request and not _valid_id(request_id):
            raise RpcError(INVALID_REQUEST, "invalid request id")
        if request.get("jsonrpc") != "2.0":
            raise RpcError(INVALID_REQUEST, "jsonrpc must be '2.0'")
        method_name = request.get("method")
        if not isinstance(method_name, str) or not method_name:
            raise RpcError(INVALID_REQUEST, "method must be a non-empty string")
        params = request.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise invalid_params("params must be a JSON object", "params")
        spec = ctx.registry.get(method_name)
        deferred = False
        if "defer" in params:
            if spec.kind != "sync" or not spec.supports_defer:
                raise invalid_params("%s does not support defer" % method_name, "defer")
            params = dict(params)
            deferred = params.pop("defer")
            if not isinstance(deferred, bool):
                raise invalid_params("parameter 'defer' must be a boolean", "defer")
        if deferred:
            result = ctx.jobs.submit(method_name, lambda job: spec.handler(ctx, params), deferred=True)
        else:
            result = spec.handler(ctx, params)
        _log_ok(request_id, method_name)
        if notification:
            return None
        return {"jsonrpc": "2.0", "id": request_id, "result": result}
    except RpcError as exc:
        _log_error(request_id, method_name, exc)
        if notification:
            return None
        return error_response(request_id, exc)
    except Exception as exc:  # pragma: no cover - last-resort guard
        debug("unhandled RPC exception:\n%s" % traceback.format_exc())
        _log_error(request_id, method_name, RpcError(INTERNAL_ERROR, str(exc)))
        if notification:
            return None
        return error_response(
            request_id,
            RpcError(
                INTERNAL_ERROR,
                "internal error: %s" % exc,
                {"exception": type(exc).__name__, "message": str(exc)},
            ),
        )


def error_response(request_id: Any, error: RpcError) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": error.as_dict()}


def _is_notification(request: Any) -> bool:
    return isinstance(request, dict) and "id" not in request


def _valid_id(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float)) and not isinstance(
        value, bool
    )

