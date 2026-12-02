"""Shared helpers for IDB, type, Hex-Rays and analysis method implementations."""

from __future__ import annotations

from typing import Any, Callable, Iterable

from idasrv.errors import REQUEST_REJECTED, RpcError, invalid_params
from idasrv.util import MAX_U64, address, b64decode, b64encode, get_address, get_int, get_str, parse_address

MAX_TRANSFER = 16 * 1024 * 1024


def read_call(ctx: Any, fn: Callable[[], Any], description: str, timeout: float = 60.0) -> Any:
    return ctx.bridge.call(fn, write=False, timeout=timeout, description=description)


def write_call(ctx: Any, fn: Callable[[], Any], description: str, timeout: float = 60.0) -> Any:
    return ctx.bridge.call(fn, write=True, timeout=timeout, description=description)


def get_optional_address(params: dict[str, Any], name: str) -> int | None:
    return get_address(params, name, required=False)


def get_range(
    params: dict[str, Any],
    *,
    start_name: str = "start",
    end_name: str = "end",
    size_name: str = "size",
    required_start: bool = True,
) -> tuple[int, int | None, int | None]:
    start = get_address(params, start_name, required=required_start)
    end = get_optional_address(params, end_name)
    size = get_int(params, size_name, minimum=1, maximum=MAX_TRANSFER)
    if end is not None and size is not None:
        raise invalid_params("specify either end or size, not both", size_name)
    if end is not None and start is not None and end < start:
        raise invalid_params("end must be greater than or equal to start", end_name)
    return start, end, size


def range_end(start: int, end: int | None, size: int | None, *, default_size: int = 1) -> int:
    if end is not None:
        return end
    amount = size if size is not None else default_size
    return start + amount


def checked_size(value: int, name: str = "size") -> int:
    if value < 1 or value > MAX_TRANSFER:
        raise invalid_params("%s must be between 1 and %d" % (name, MAX_TRANSFER), name)
    return value


def bytes_from_params(params: dict[str, Any], *, required: bool = True) -> bytes:
    data = get_str(params, "data", allow_empty=True)
    data_hex = get_str(params, "data_hex", allow_empty=True)
    if data is not None and data_hex is not None:
        raise invalid_params("specify either data or data_hex, not both", "data")
    if data is not None:
        return b64decode(data, "data")
    if data_hex is not None:
        text = data_hex.strip().replace(" ", "").replace("_", "")
        if text.startswith("0x"):
            text = text[2:]
        if len(text) % 2:
            raise invalid_params("data_hex must contain an even number of digits", "data_hex")
        try:
            return bytes.fromhex(text)
        except ValueError:
            raise invalid_params("data_hex contains non-hexadecimal characters", "data_hex")
    if required:
        raise invalid_params("missing required parameter 'data' or 'data_hex'", "data")
    return b""


def bytes_result(ea: int, data: bytes) -> dict[str, Any]:
    return {
        "ea": address(ea),
        "size": len(data),
        "encoding": "base64",
        "data": b64encode(data),
        "hex": data.hex(),
    }


def tinfo_text(tif: Any) -> str:
    try:
        text = tif.dstr()
        if text:
            return str(text)
    except Exception:
        pass
    try:
        return str(tif)
    except Exception:
        return ""


def tinfo_kind(tif: Any) -> str:
    for name in ("struct", "union", "enum", "func", "typedef", "ptr", "array", "udt"):
        predicate = getattr(tif, "is_" + name, None)
        if predicate is None:
            continue
        try:
            if predicate():
                return name
        except Exception:
            continue
    return "other"


def tinfo_size(tif: Any) -> int | None:
    try:
        size = int(tif.get_size())
    except Exception:
        return None
    return size if 0 <= size < MAX_U64 else None


def tinfo_summary(tif: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "decl": tinfo_text(tif),
        "kind": tinfo_kind(tif),
    }
    size = tinfo_size(tif)
    if size is not None:
        result["size"] = size
    for attr in ("get_tid", "get_ordinal"):
        fn = getattr(tif, attr, None)
        if fn is None:
            continue
        try:
            value = int(fn())
        except Exception:
            continue
        if 0 <= value < MAX_U64 and (attr != "get_ordinal" or value != 0):
            result[attr.removeprefix("get_")] = value
    return result


def tinfo_code(typeinf: Any, code: Any, action: str) -> Any:
    try:
        numeric = int(code)
    except Exception:
        numeric = None
    ok = getattr(typeinf, "TERR_OK", 0)
    if numeric is not None and numeric != int(ok):
        message = action
        try:
            detail = typeinf.tinfo_errstr(code)
        except Exception:
            detail = None
        if detail:
            message += ": %s" % detail
        raise RpcError(REQUEST_REJECTED, message, {"tinfo_code": numeric})
    return code


def parse_tinfo(
    typeinf: Any,
    decl: str,
    *,
    til: Any = None,
    flags: int = 0,
    action: str = "type declaration was rejected",
) -> Any:
    tif = typeinf.tinfo_t()
    parse_flags = int(flags) | int(getattr(typeinf, "PT_SIL", 0)) | int(
        getattr(typeinf, "PT_TYP", 0)
    )
    try:
        ok = bool(tif.parse(decl, til, parse_flags))
    except Exception as exc:
        raise RpcError(REQUEST_REJECTED, "%s: %s" % (action, exc), {"decl": decl}) from exc
    if not ok:
        raise RpcError(REQUEST_REJECTED, action, {"decl": decl})
    return tif


def resolve_tinfo(typeinf: Any, name: str, *, til: Any = None) -> Any:
    library = til if til is not None else typeinf.get_idati()
    tif = library.get_named_type(name)
    if tif is None:
        raise RpcError(REQUEST_REJECTED, "type not found", {"name": name})
    return tif


def save_named_tinfo(typeinf: Any, tif: Any, name: str, *, flags: int = 0) -> None:
    code = tif.set_named_type(typeinf.get_idati(), name, int(flags))
    tinfo_code(typeinf, code, "failed to store type %r" % name)


def function_at(ida_funcs: Any, ea: int) -> Any:
    func = ida_funcs.get_func(ea)
    if func is None:
        raise RpcError(REQUEST_REJECTED, "no function at address", {"ea": address(ea)})
    return func


def function_details(typeinf: Any, tif: Any) -> Any:
    details = typeinf.func_type_data_t()
    if not tif.get_func_details(details):
        raise RpcError(REQUEST_REJECTED, "type is not a function prototype")
    return details


def funcarg_to_dict(typeinf: Any, item: Any, index: int) -> dict[str, Any]:
    return {
        "index": index,
        "name": str(getattr(item, "name", "") or ""),
        "type": tinfo_summary(item.type) if getattr(item, "type", None) is not None else None,
        "comment": str(getattr(item, "cmt", "") or ""),
        "flags": int(getattr(item, "flags", 0) or 0),
    }


def details_to_dict(typeinf: Any, details: Any) -> dict[str, Any]:
    cc = None
    try:
        cc = int(details.get_explicit_cc())
    except Exception:
        pass
    return {
        "return_type": tinfo_summary(details.rettype) if details.rettype else None,
        "call_convention": cc,
        "arg_count": len(details),
        "args": [funcarg_to_dict(typeinf, item, index) for index, item in enumerate(details)],
    }


def make_funcarg(typeinf: Any, name: str, tif: Any, *, comment: str = "") -> Any:
    arg = typeinf.funcarg_t()
    arg.name = name
    arg.type = tif
    if comment:
        arg.cmt = comment
    return arg


def save_function_details(typeinf: Any, ea: int, tif: Any, details: Any) -> None:
    if not tif.create_func(details):
        raise RpcError(REQUEST_REJECTED, "failed to build function prototype", {"ea": address(ea)})
    flags = int(getattr(typeinf, "TINFO_DEFINITE", 0))
    if not typeinf.apply_tinfo(ea, tif, flags):
        raise RpcError(REQUEST_REJECTED, "failed to apply function prototype", {"ea": address(ea)})


def find_lvar(cfunc: Any, name: str) -> Any:
    for lvar in cfunc.get_lvars():
        if str(getattr(lvar, "name", "")) == name:
            return lvar
    raise RpcError(REQUEST_REJECTED, "local variable not found", {"name": name})


def lvar_saved_info(hexrays: Any, lvar: Any) -> Any:
    info = hexrays.lvar_saved_info_t()
    locator = hexrays.lvar_locator_t()
    try:
        locator.location = lvar.location
        locator.defea = lvar.defea
        info.ll = locator
    except Exception:
        try:
            info.ll = lvar
        except Exception:
            pass
    info.name = str(getattr(lvar, "name", "") or "")
    info.type = getattr(lvar, "tif", None)
    info.cmt = str(getattr(lvar, "cmt", "") or "")
    try:
        info.size = int(getattr(lvar, "width", -1))
    except Exception:
        info.size = -1
    info.flags = 0
    return info


def cfunc_for_ea(ida_funcs: Any, hexrays: Any, ea: int) -> tuple[int, Any]:
    func = function_at(ida_funcs, ea)
    if not hexrays.init_hexrays_plugin():
        raise RpcError(REQUEST_REJECTED, "Hex-Rays decompiler is not available")
    failure = hexrays.hexrays_failure_t()
    cfunc = hexrays.decompile_func(func, failure)
    if cfunc is None:
        data: dict[str, Any] = {"ea": address(func.start_ea)}
        try:
            data["failure"] = failure.desc()
        except Exception:
            pass
        raise RpcError(REQUEST_REJECTED, "decompilation failed", data)
    return int(func.start_ea), cfunc


def paginate(rows: Iterable[dict[str, Any]], offset: int, limit: int) -> list[dict[str, Any]]:
    return list(rows)[offset : offset + limit]


def require_any(params: dict[str, Any], *names: str) -> None:
    if not any(params.get(name) is not None for name in names):
        raise invalid_params("at least one of %s is required" % ", ".join(names), names[0])


def parse_address_value(value: Any, name: str) -> int:
    return parse_address(value, name)
