"""Parameter parsing and JSON-safe serialization helpers."""

from __future__ import annotations

import base64
import binascii
import math
import re
from typing import Any, Iterable

from .errors import INVALID_PARAMS, RpcError, invalid_params

MAX_U64 = (1 << 64) - 1
MAX_I64 = (1 << 63) - 1


def now() -> float:
    import time

    return time.time()


def require_mapping(value: Any, name: str = "params") -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise invalid_params("%s must be a JSON object" % name, name)
    return value


def get_str(
    params: dict[str, Any],
    name: str,
    *,
    required: bool = False,
    default: str | None = None,
    allow_empty: bool = False,
) -> str | None:
    if name not in params or params[name] is None:
        if required:
            raise invalid_params("missing required parameter %r" % name, name)
        return default
    value = params[name]
    if not isinstance(value, str):
        raise invalid_params("parameter %r must be a string" % name, name)
    if not allow_empty and not value:
        if required:
            raise invalid_params("parameter %r must not be empty" % name, name)
        return default
    return value


def get_bool(
    params: dict[str, Any], name: str, *, default: bool = False
) -> bool:
    if name not in params or params[name] is None:
        return default
    value = params[name]
    if not isinstance(value, bool):
        raise invalid_params("parameter %r must be a boolean" % name, name)
    return value


def get_int(
    params: dict[str, Any],
    name: str,
    *,
    required: bool = False,
    default: int | None = None,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int | None:
    if name not in params or params[name] is None:
        if required:
            raise invalid_params("missing required parameter %r" % name, name)
        return default
    value = parse_int(params[name], name, minimum=minimum, maximum=maximum)
    return value


def parse_int(
    value: Any,
    name: str = "value",
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or value is None:
        raise invalid_params("parameter %r must be an integer" % name, name)
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            raise invalid_params("parameter %r must be an integer" % name, name)
        parsed = int(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise invalid_params("parameter %r must be an integer" % name, name)
        try:
            parsed = int(text, 0)
        except ValueError:
            raise invalid_params(
                "parameter %r must be an integer or 0x-prefixed string" % name,
                name,
            )
    else:
        raise invalid_params("parameter %r must be an integer" % name, name)
    if minimum is not None and parsed < minimum:
        raise invalid_params(
            "parameter %r must be >= %d" % (name, minimum), name
        )
    if maximum is not None and parsed > maximum:
        raise invalid_params(
            "parameter %r must be <= %d" % (name, maximum), name
        )
    return parsed


def parse_address(value: Any, name: str = "ea") -> int:
    return parse_int(value, name, minimum=0, maximum=MAX_U64)


def get_address(
    params: dict[str, Any], name: str = "ea", *, required: bool = True
) -> int | None:
    if name not in params or params[name] is None:
        if required:
            raise invalid_params("missing required parameter %r" % name, name)
        return None
    return parse_address(params[name], name)


def get_regex(
    params: dict[str, Any], name: str
) -> re.Pattern[str] | None:
    """Compile an optional case-insensitive regex filter from params."""
    pattern = get_str(params, name, default=None, allow_empty=True)
    if not pattern:
        return None
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise invalid_params(
            "parameter %r is not a valid regular expression: %s" % (name, exc),
            name,
        )


def regex_search(pattern: re.Pattern[str] | None, value: Any) -> bool:
    if pattern is None:
        return True
    text = "" if value is None else str(value)
    return pattern.search(text) is not None


def regex_search_any(pattern: re.Pattern[str] | None, *values: Any) -> bool:
    if pattern is None:
        return True
    return any(regex_search(pattern, value) for value in values)


def filter_rows(
    rows: Iterable[dict[str, Any]], **patterns: re.Pattern[str] | None
) -> list[dict[str, Any]]:
    """Filter row dicts by row field name; None means no filter for that field."""
    materialized = list(rows)
    active = [(field, pattern) for field, pattern in patterns.items() if pattern is not None]
    if not active:
        return materialized
    return [
        row
        for row in materialized
        if all(regex_search(pattern, row.get(field)) for field, pattern in active)
    ]


def address(value: Any) -> str | None:
    if value is None:
        return None
    try:
        parsed = int(value)
    except Exception:
        return None
    if parsed < 0:
        return None
    return "0x%x" % parsed


def serializable_int(value: int) -> int | str:
    """Keep small integers numeric, but avoid losing 64-bit values in JS."""
    return value if -MAX_I64 <= value <= MAX_I64 else str(value)


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(value: str, name: str = "data") -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        raise invalid_params("parameter %r must be valid base64" % name, name)


def json_safe(value: Any, *, depth: int = 0) -> Any:
    """Best-effort conversion of arbitrary IDAPython values to JSON."""
    if depth > 8:
        return repr(value)
    if value is None or isinstance(value, (bool, int, float, str)):
        if isinstance(value, float) and not math.isfinite(value):
            return str(value)
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"encoding": "base64", "data": b64encode(bytes(value))}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [json_safe(item, depth=depth + 1) for item in value]
    if isinstance(value, dict):
        return {
            str(key): json_safe(item, depth=depth + 1)
            for key, item in value.items()
        }
    return repr(value)


def parse_event_list(value: Any, default: Iterable[str]) -> set[str]:
    if value is None:
        return set(default)
    if not isinstance(value, list) or not value:
        raise invalid_params("parameter 'events' must be a non-empty array", "events")
    result: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item:
            raise invalid_params("event names must be non-empty strings", "events")
        result.add(item)
    return result


def parse_timeout_ms(
    params: dict[str, Any], *, default: int = 30000, maximum: int = 3_600_000
) -> int:
    value = get_int(
        params,
        "timeout_ms",
        default=default,
        minimum=1,
        maximum=maximum,
    )
    assert value is not None
    return value


def rpc_internal(message: str, exc: BaseException) -> RpcError:
    return RpcError(
        INVALID_PARAMS if False else -32603,
        message,
        {"exception": type(exc).__name__, "message": str(exc)},
    )

