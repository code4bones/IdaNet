"""Implementation of the extended IDB operations."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import re
from typing import Any

from idasrv.api._shared import (
    MAX_TRANSFER,
    bytes_from_params,
    bytes_result,
    checked_size,
    function_at,
    parse_tinfo,
    read_call,
    require_any,
    write_call,
)
from idasrv.errors import REQUEST_REJECTED, RpcError, invalid_params
from idasrv.util import (
    MAX_U64,
    address,
    filter_rows,
    get_address,
    get_bool,
    get_int,
    get_regex,
    get_str,
    regex_search_any,
)


def _item_flags_dict(ida_bytes: Any, ea: int) -> dict[str, Any]:
    flags = ida_bytes.get_flags(ea)
    checks = {
        "loaded": "is_loaded",
        "code": "is_code",
        "data": "is_data",
        "unknown": "is_unknown",
        "head": "is_head",
        "tail": "is_tail",
        "strlit": "is_strlit",
    }
    result: dict[str, Any] = {}
    for key, name in checks.items():
        fn = getattr(ida_bytes, name, None)
        if fn is None:
            continue
        try:
            if name == "is_loaded":
                result[key] = bool(fn(ea))
            else:
                result[key] = bool(fn(flags))
        except Exception:
            pass
    return result


def _comment_ea(params: dict[str, Any]) -> int:
    ea = get_address(params, "ea", required=True)
    assert ea is not None
    return ea


def _extra_what(lines: Any, params: dict[str, Any]) -> int:
    kind = get_str(params, "kind", default="prev")
    line = get_int(params, "line", default=0, minimum=0, maximum=10000)
    assert kind is not None and line is not None
    if kind not in {"prev", "next"}:
        raise invalid_params("kind must be prev or next", "kind")
    base = int(lines.E_PREV if kind == "prev" else lines.E_NEXT)
    return base + line


def _search_addr(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, (tuple, list)):
        if not value:
            return None
        return _search_addr(value[0])
    if hasattr(value, "ea"):
        return _search_addr(getattr(value, "ea"))
    try:
        parsed = int(value)
    except Exception:
        return None
    if parsed < 0 or parsed == 0xFFFFFFFFFFFFFFFF:
        return None
    return parsed


def _function_dict(ida_funcs: Any, func: Any) -> dict[str, Any]:
    return {
        "ea": address(func.start_ea),
        "start": address(func.start_ea),
        "end": address(func.end_ea),
        "size": int(func.end_ea - func.start_ea),
        "name": ida_funcs.get_func_name(func.start_ea) or "",
        "flags": int(func.flags),
        "bitness": int(ida_funcs.get_func_bits(func)),
        "frame": int(getattr(func, "frsize", 0) or 0),
        "argsize": int(getattr(func, "argsize", 0) or 0),
        "frregs": int(getattr(func, "frregs", 0) or 0),
    }


def name_get(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    flags = get_int(params, "flags", default=0, minimum=0, maximum=0xFFFFFFFF) or 0

    def collect() -> dict[str, Any]:
        import ida_name

        return {
            "ea": address(ea),
            "name": ida_name.get_name(ea) or "",
            "short_name": ida_name.get_short_name(ea, flags) or "",
            "long_name": ida_name.get_long_name(ea, flags) or "",
            "ea_name": ida_name.get_ea_name(ea, flags) or "",
        }

    return read_call(ctx, collect, "idb.name_get", 20.0)


def name_set(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    name = get_str(params, "name", required=True, allow_empty=True)
    flags = get_int(params, "flags", default=0, minimum=0, maximum=0xFFFFFFFF) or 0
    assert name is not None

    def mutate() -> dict[str, Any]:
        import ida_name

        ok = bool(ida_name.set_name(ea, name, flags))
        return {"ea": address(ea), "name": ida_name.get_name(ea) or "", "ok": ok}

    return write_call(ctx, mutate, "idb.name_set", 20.0)


def name_force(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    name = get_str(params, "name", required=True)
    flags = get_int(params, "flags", default=0, minimum=0, maximum=0xFFFFFFFF) or 0
    assert name is not None

    def mutate() -> dict[str, Any]:
        import ida_name

        ok = bool(ida_name.force_name(ea, name, flags))
        return {"ea": address(ea), "name": ida_name.get_name(ea) or "", "ok": ok}

    return write_call(ctx, mutate, "idb.name_force", 20.0)


def name_demangle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params, "ea", required=False)
    name = get_str(params, "name", allow_empty=False)
    disable_mask = get_int(params, "disable_mask", default=0, minimum=0) or 0
    demreq = get_int(params, "demreq", default=0, minimum=0) or 0
    require_any(params, "ea", "name")

    def collect() -> dict[str, Any]:
        import ida_name

        source = name
        if source is None and ea is not None:
            source = ida_name.get_name(ea) or ""
        if not source:
            raise RpcError(REQUEST_REJECTED, "no name available for demangling")
        if demreq:
            result = ida_name.demangle_name(source, disable_mask, demreq)
        else:
            result = ida_name.demangle_name(source, disable_mask)
        return {"name": source, "demangled": result or ""}

    return read_call(ctx, collect, "idb.name_demangle", 20.0)


def comment_get(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    repeatable = get_bool(params, "repeatable", default=False)

    def collect() -> dict[str, Any]:
        import ida_bytes

        return {
            "ea": address(ea),
            "repeatable": repeatable,
            "comment": ida_bytes.get_cmt(ea, repeatable) or "",
        }

    return read_call(ctx, collect, "idb.comment_get", 20.0)


def comment_set(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    comment = get_str(params, "comment", default="", allow_empty=True) or ""
    repeatable = get_bool(params, "repeatable", default=False)

    def mutate() -> dict[str, Any]:
        import ida_bytes

        ok = bool(ida_bytes.set_cmt(ea, comment, repeatable))
        return {"ea": address(ea), "repeatable": repeatable, "ok": ok}

    return write_call(ctx, mutate, "idb.comment_set", 20.0)


def comment_func_get(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    repeatable = get_bool(params, "repeatable", default=False)

    def collect() -> dict[str, Any]:
        import ida_funcs

        func = function_at(ida_funcs, ea)
        return {
            "ea": address(func.start_ea),
            "repeatable": repeatable,
            "comment": ida_funcs.get_func_cmt(func, repeatable) or "",
        }

    return read_call(ctx, collect, "idb.comment_func_get", 20.0)


def comment_func_set(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    comment = get_str(params, "comment", default="", allow_empty=True) or ""
    repeatable = get_bool(params, "repeatable", default=False)

    def mutate() -> dict[str, Any]:
        import ida_funcs

        func = function_at(ida_funcs, ea)
        ok = bool(ida_funcs.set_func_cmt(func, comment, repeatable))
        return {"ea": address(func.start_ea), "repeatable": repeatable, "ok": ok}

    return write_call(ctx, mutate, "idb.comment_func_set", 20.0)


def comment_extra_get(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)

    def collect() -> dict[str, Any]:
        import ida_lines

        what = _extra_what(ida_lines, params)
        comment = ida_lines.get_extra_cmt(ea, what)
        if isinstance(comment, int):
            comment = ""
        return {"ea": address(ea), "what": what, "comment": comment or ""}

    return read_call(ctx, collect, "idb.comment_extra_get", 20.0)


def comment_extra_set(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    comment = get_str(params, "comment", default="", allow_empty=True) or ""

    def mutate() -> dict[str, Any]:
        import ida_lines

        what = _extra_what(ida_lines, params)
        ok = bool(ida_lines.update_extra_cmt(ea, what, comment))
        return {"ea": address(ea), "what": what, "ok": ok}

    return write_call(ctx, mutate, "idb.comment_extra_set", 20.0)


def comment_extra_del(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)

    def mutate() -> dict[str, Any]:
        import ida_lines

        what = _extra_what(ida_lines, params)
        ok = bool(ida_lines.del_extra_cmt(ea, what))
        return {"ea": address(ea), "what": what, "ok": ok}

    return write_call(ctx, mutate, "idb.comment_extra_del", 20.0)


def bytes_read(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    size = checked_size(get_int(params, "size", required=True, minimum=1, maximum=MAX_TRANSFER) or 0)

    def collect() -> dict[str, Any]:
        import ida_bytes

        data = ida_bytes.get_bytes(ea, size)
        if data is None:
            raise RpcError(REQUEST_REJECTED, "bytes are not available", {"ea": address(ea), "size": size})
        return bytes_result(ea, bytes(data))

    return read_call(ctx, collect, "idb.bytes_read", 30.0)


def bytes_write(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    data = bytes_from_params(params)
    if len(data) > MAX_TRANSFER:
        raise invalid_params("data exceeds %d bytes" % MAX_TRANSFER, "data")

    def mutate() -> dict[str, Any]:
        import ida_bytes

        ida_bytes.put_bytes(ea, data)
        return bytes_result(ea, data)

    return write_call(ctx, mutate, "idb.bytes_write", 30.0)


def bytes_patch(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    data = bytes_from_params(params)
    if len(data) > MAX_TRANSFER:
        raise invalid_params("data exceeds %d bytes" % MAX_TRANSFER, "data")

    def mutate() -> dict[str, Any]:
        import ida_bytes

        ida_bytes.patch_bytes(ea, data)
        return bytes_result(ea, data)

    return write_call(ctx, mutate, "idb.bytes_patch", 30.0)


def bytes_revert(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    size = checked_size(get_int(params, "size", required=True, minimum=1, maximum=MAX_TRANSFER) or 0)

    def mutate() -> dict[str, Any]:
        import ida_bytes

        reverted = 0
        for current in range(ea, ea + size):
            if bool(ida_bytes.revert_byte(current)):
                reverted += 1
        return {"ea": address(ea), "requested": size, "reverted": reverted, "ok": reverted > 0}

    return write_call(ctx, mutate, "idb.bytes_revert", 30.0)


def bytes_original(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    size = checked_size(get_int(params, "size", required=True, minimum=1, maximum=MAX_TRANSFER) or 0)

    def collect() -> dict[str, Any]:
        import ida_bytes

        data = bytes(int(ida_bytes.get_original_byte(ea + offset)) & 0xFF for offset in range(size))
        return bytes_result(ea, data)

    return read_call(ctx, collect, "idb.bytes_original", 30.0)


def item_info(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)

    def collect() -> dict[str, Any]:
        import ida_bytes
        import ida_lines

        size = int(ida_bytes.get_item_size(ea))
        line = ida_lines.generate_disasm_line(ea, 0)
        return {
            "ea": address(ea),
            "size": size,
            "flags": int(ida_bytes.get_flags(ea)),
            "disasm": ida_lines.tag_remove(line) if line else "",
            **_item_flags_dict(ida_bytes, ea),
        }

    return read_call(ctx, collect, "idb.item_info", 20.0)


def item_make_code(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)

    def mutate() -> dict[str, Any]:
        import ida_ua

        size = int(ida_ua.create_insn(ea))
        return {"ea": address(ea), "size": size, "ok": size > 0}

    return write_call(ctx, mutate, "idb.item_make_code", 30.0)


def item_make_data(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    kind = get_str(params, "kind", required=True)
    size = get_int(params, "size", default=1, minimum=1, maximum=MAX_TRANSFER) or 1
    force = get_bool(params, "force", default=False)
    tid = get_int(params, "tid", default=None, minimum=0)
    alignment = get_int(params, "alignment", default=0, minimum=0, maximum=31) or 0
    assert kind is not None
    allowed = {"byte", "word", "dword", "qword", "float", "double", "struct", "align"}
    if kind not in allowed:
        raise invalid_params("kind must be one of %s" % ", ".join(sorted(allowed)), "kind")
    if kind == "struct" and tid is None:
        raise invalid_params("tid is required for struct data", "tid")

    def mutate() -> dict[str, Any]:
        import ida_bytes

        if kind == "align":
            ok = bool(ida_bytes.create_align(ea, size, alignment))
        elif kind == "struct":
            ok = bool(ida_bytes.create_struct(ea, size, int(tid), force))
        else:
            fn = getattr(ida_bytes, "create_" + kind)
            ok = bool(fn(ea, size, force))
        return {"ea": address(ea), "kind": kind, "size": size, "ok": ok}

    return write_call(ctx, mutate, "idb.item_make_data", 30.0)


def item_make_string(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    size = get_int(params, "size", required=True, minimum=1, maximum=MAX_TRANSFER) or 1
    strtype = get_int(params, "strtype", default=None, minimum=0)

    def mutate() -> dict[str, Any]:
        import ida_bytes
        import ida_nalt

        value = int(ida_nalt.STRTYPE_C) if strtype is None else int(strtype)
        ok = bool(ida_bytes.create_strlit(ea, size, value))
        return {"ea": address(ea), "size": size, "strtype": value, "ok": ok}

    return write_call(ctx, mutate, "idb.item_make_string", 30.0)


def item_undefine(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    size = get_int(params, "size", default=1, minimum=1, maximum=MAX_TRANSFER) or 1
    flags = get_int(params, "flags", default=0, minimum=0) or 0

    def mutate() -> dict[str, Any]:
        import ida_bytes

        ok = bool(ida_bytes.del_items(ea, flags, size))
        return {"ea": address(ea), "size": size, "ok": ok}

    return write_call(ctx, mutate, "idb.item_undefine", 30.0)


def _search_window(params: dict[str, Any]) -> tuple[int, int, int, int, re.Pattern[str] | None]:
    start = get_address(params, "start")
    end = get_address(params, "end", required=False)
    size = get_int(params, "size", minimum=1, maximum=MAX_TRANSFER)
    offset = get_int(params, "offset", default=0, minimum=0)
    limit = get_int(params, "limit", default=100, minimum=1, maximum=10000)
    regex = get_regex(params, "address_regex")
    if size is not None:
        if end is not None:
            raise invalid_params("specify either end or size, not both", "size")
        end = start + size
        if end > MAX_U64:
            raise invalid_params("range exceeds the address space", "size")
    if end is not None and end <= start:
        raise invalid_params("end must be greater than start", "end")
    return start, MAX_U64 if end is None else end, offset, limit, regex


def _match_page(window: tuple, hits: Iterator[int], **fields: Any) -> dict[str, Any]:
    start, end, offset, limit, regex = window
    rows = []
    skipped = 0
    for hit in hits:
        if regex_search_any(regex, address(hit)):
            if skipped < offset:
                skipped += 1
            else:
                rows.append({"ea": address(hit), **fields})
                if len(rows) == limit:
                    break
    return {"start": address(start), "end": address(end) if end != MAX_U64 else None,
            "offset": offset, "count": len(rows), "matches": rows}


def _binary_matches(
    find: Callable[..., int], pattern: str, flags: int, forward: bool, start: int, end: int,
) -> Iterator[int]:
    while start < end:
        hit = int(find(pattern, start, range_end=end, flags=flags))
        if not start <= hit < end:
            break
        yield hit
        if forward:
            start = hit + 1
        else:
            end = hit


def _byte_search(ctx: Any, params: dict[str, Any], *, string: bool) -> dict[str, Any]:
    window = _search_window(params)
    field = "text" if string else "pattern"
    pattern = get_str(params, field, required=True)
    flags = get_int(params, "flags", minimum=0, maximum=0xFFFFFFFF)

    def collect() -> dict[str, Any]:
        import ida_bytes
        import ida_ida

        effective_flags = flags
        if effective_flags is None:
            effective_flags = ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOSHOW
        find = ida_bytes.find_string if string else ida_bytes.find_bytes
        start, end = window[:2]
        if end == MAX_U64:
            end = ida_ida.inf_get_max_ea()
        try:
            hits = _binary_matches(find, pattern, effective_flags,
                                   not (effective_flags & ida_bytes.BIN_SEARCH_BACKWARD), start, end)
            return _match_page(window, hits, **({"text": pattern} if string else {}))
        except Exception as exc:
            if str(exc).startswith("Could not parse pattern:"):
                raise invalid_params(str(exc), field) from exc
            raise

    return read_call(ctx, collect, "idb.search_string" if string else "idb.search_bytes")


def search_bytes(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    return _byte_search(ctx, params, string=False)


def search_string(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    return _byte_search(ctx, params, string=True)


def _ida_search_hits(
    find: Callable[[int], Any], forward: bool, start: int, end: int,
) -> Iterator[int]:
    current = max(0, start - 1) if forward else end
    while True:
        hit = _search_addr(find(current))
        if hit is None or not start <= hit < end:
            break
        if (forward and hit <= current) or (not forward and hit >= current):
            break
        yield hit
        current = hit


def search_imm(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    window = _search_window(params)
    value = get_int(params, "value", required=True, minimum=0, maximum=MAX_U64)
    sflag = get_int(params, "sflag", minimum=0, maximum=0x7FFFFFFF)

    def collect() -> dict[str, Any]:
        import ida_ida
        import ida_search

        flags = ida_search.SEARCH_DOWN if sflag is None else sflag
        flags |= ida_search.SEARCH_NOSHOW
        start, end = window[:2]
        if end == MAX_U64:
            end = ida_ida.inf_get_max_ea()
        hits = _ida_search_hits(lambda ea: ida_search.find_imm(ea, flags, value),
                                ida_search.search_down(flags), start, end)
        return _match_page(window, hits, value=value)

    return read_call(ctx, collect, "idb.search_imm")


def search_text(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    window = _search_window(params)
    text = get_str(params, "text", required=True)
    y = get_int(params, "y", default=0, minimum=0, maximum=0x7FFFFFFF)
    x = get_int(params, "x", default=0, minimum=0, maximum=0x7FFFFFFF)
    sflag = get_int(params, "sflag", minimum=0, maximum=0x7FFFFFFF)

    def collect() -> dict[str, Any]:
        import ida_ida
        import ida_search

        flags = ida_search.SEARCH_DOWN if sflag is None else sflag
        flags |= ida_search.SEARCH_NOSHOW
        start, end = window[:2]
        if end == MAX_U64:
            end = ida_ida.inf_get_max_ea()
        hits = _ida_search_hits(lambda ea: ida_search.find_text(ea, y, x, text, flags),
                                ida_search.search_down(flags), start, end)
        return _match_page(window, hits, text=text)

    return read_call(ctx, collect, "idb.search_text")


def search_name(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    offset = get_int(params, "offset", default=0, minimum=0) or 0
    limit = get_int(params, "limit", default=1000, minimum=1, maximum=10000) or 1000
    name_regex = get_regex(params, "name_regex")
    address_regex = get_regex(params, "address_regex")

    def collect() -> dict[str, Any]:
        import idautils

        rows = [{"ea": address(ea), "name": name} for ea, name in idautils.Names()]
        rows = filter_rows(rows, name=name_regex)
        if address_regex is not None:
            rows = [row for row in rows if regex_search_any(address_regex, row.get("ea"))]
        total = len(rows)
        page = rows[offset : offset + limit]
        return {"total": total, "offset": offset, "count": len(page), "names": page}

    return read_call(ctx, collect, "idb.search_name", 60.0)


def entries(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    offset = get_int(params, "offset", default=0, minimum=0) or 0
    limit = get_int(params, "limit", default=1000, minimum=1, maximum=10000) or 1000
    name_regex = get_regex(params, "name_regex")
    address_regex = get_regex(params, "address_regex")

    def collect() -> dict[str, Any]:
        import ida_entry

        rows = []
        for index in range(int(ida_entry.get_entry_qty())):
            ordinal = int(ida_entry.get_entry_ordinal(index))
            ea = int(ida_entry.get_entry(ordinal))
            rows.append(
                {
                    "index": index,
                    "ordinal": ordinal,
                    "ea": address(ea),
                    "name": ida_entry.get_entry_name(ordinal) or "",
                    "forwarder": ida_entry.get_entry_forwarder(ordinal) or "",
                }
            )
        rows = filter_rows(rows, name=name_regex)
        if address_regex is not None:
            rows = [row for row in rows if regex_search_any(address_regex, row.get("ea"))]
        total = len(rows)
        page = rows[offset : offset + limit]
        return {"total": total, "offset": offset, "count": len(page), "entries": page}

    return read_call(ctx, collect, "idb.entries", 30.0)


def entry_add(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params, "ea", required=True)
    name = get_str(params, "name", required=True)
    ordinal = get_int(params, "ordinal", default=None, minimum=0)
    makecode = get_bool(params, "makecode", default=True)
    assert ea is not None and name is not None

    def mutate() -> dict[str, Any]:
        import ida_entry

        value = ordinal
        if value is None:
            value = 1
            for index in range(int(ida_entry.get_entry_qty())):
                value = max(value, int(ida_entry.get_entry_ordinal(index)) + 1)
        ok = bool(ida_entry.add_entry(int(value), ea, name, makecode))
        return {"ea": address(ea), "ordinal": int(value), "name": name, "ok": ok}

    return write_call(ctx, mutate, "idb.entry_add", 30.0)


def entry_rename(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ordinal = get_int(params, "ordinal", required=True, minimum=0)
    name = get_str(params, "name", required=True)
    flags = get_int(params, "flags", default=0, minimum=0) or 0
    assert ordinal is not None and name is not None

    def mutate() -> dict[str, Any]:
        import ida_entry

        ok = bool(ida_entry.rename_entry(int(ordinal), name, flags))
        return {"ordinal": int(ordinal), "name": name, "ok": ok}

    return write_call(ctx, mutate, "idb.entry_rename", 30.0)


def entry_forwarder_set(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ordinal = get_int(params, "ordinal", required=True, minimum=0)
    name = get_str(params, "forwarder", default="", allow_empty=True) or ""
    flags = get_int(params, "flags", default=0, minimum=0) or 0
    assert ordinal is not None

    def mutate() -> dict[str, Any]:
        import ida_entry

        ok = bool(ida_entry.set_entry_forwarder(int(ordinal), name, flags))
        return {"ordinal": int(ordinal), "forwarder": name, "ok": ok}

    return write_call(ctx, mutate, "idb.entry_forwarder_set", 30.0)


def function_get(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)

    def collect() -> dict[str, Any]:
        import ida_funcs

        return _function_dict(ida_funcs, function_at(ida_funcs, ea))

    return read_call(ctx, collect, "idb.function_get")


def function_add(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    start = _comment_ea(params)
    end = get_address(params, "end", required=False)
    if end is not None and end <= start:
        raise invalid_params("end must be greater than ea", "end")

    def mutate() -> dict[str, Any]:
        import ida_funcs
        from ida_idaapi import BADADDR

        ok = bool(ida_funcs.add_func(start, BADADDR if end is None else end))
        return {"ea": address(start), "ok": ok}

    return write_call(ctx, mutate, "idb.function_add")


def function_delete(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)

    def mutate() -> dict[str, Any]:
        import ida_funcs

        start = function_at(ida_funcs, ea).start_ea
        return {"ea": address(start), "ok": bool(ida_funcs.del_func(start))}

    return write_call(ctx, mutate, "idb.function_delete")


def function_rename(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    name = get_str(params, "name", required=True, allow_empty=True)
    flags = get_int(params, "flags", default=0, minimum=0, maximum=0xFFFFFFFF)

    def mutate() -> dict[str, Any]:
        import ida_funcs
        import ida_name

        start = function_at(ida_funcs, ea).start_ea
        ok = bool(ida_name.set_name(start, name, flags))
        return {"ea": address(start), "name": ida_funcs.get_func_name(start) or "", "ok": ok}

    return write_call(ctx, mutate, "idb.function_rename")


def function_bounds_set(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    start = get_address(params, "start", required=False)
    end = get_address(params, "end", required=False)
    require_any(params, "start", "end")

    def mutate() -> dict[str, Any]:
        import ida_funcs

        func = function_at(ida_funcs, ea)
        old_start, old_end = func.start_ea, func.end_ea
        new_start = old_start if start is None else start
        new_end = old_end if end is None else end
        if new_start >= new_end:
            raise invalid_params("end must be greater than start", "end")

        operations = []
        if new_end != old_end:
            operations.append(("end", new_end))
        if new_start != old_start:
            move = ("start", new_start)
            if new_end <= old_start:
                operations.insert(0, move)
            else:
                operations.append(move)

        current = old_start
        changes = {}
        for field, value in operations:
            if field == "start":
                code = int(ida_funcs.set_func_start(current, value))
                changes[field] = code == ida_funcs.MOVE_FUNC_OK
                if changes[field]:
                    current = value
            else:
                changes[field] = bool(ida_funcs.set_func_end(current, value))
            if not changes[field]:
                break

        updated = function_at(ida_funcs, current)
        return {**_function_dict(ida_funcs, updated), "ok": all(changes.values()), "changes": changes}

    return write_call(ctx, mutate, "idb.function_bounds_set")


def function_flags(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    flags = get_int(params, "flags", minimum=0, maximum=0xFFFFFFFF)
    call = read_call if flags is None else write_call

    def access() -> dict[str, Any]:
        import ida_funcs

        func = function_at(ida_funcs, ea)
        ok = True
        if flags is not None and flags != int(func.flags):
            original = int(func.flags)
            if (original ^ flags) & (ida_funcs.FUNC_TAIL | ida_funcs.FUNC_FRAME):
                raise invalid_params("frame and tail flags are managed by IDA", "flags")
            func.flags = flags
            ok = bool(ida_funcs.update_func(func))
            if not ok:
                func.flags = original
        return {"ea": address(func.start_ea), "flags": int(func.flags), "ok": ok}

    return call(ctx, access, "idb.function_flags")


def function_chunks(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    offset = get_int(params, "offset", default=0, minimum=0)
    limit = get_int(params, "limit", default=1000, minimum=1, maximum=10000)
    regex = get_regex(params, "address_regex")

    def collect() -> dict[str, Any]:
        import ida_funcs

        func = function_at(ida_funcs, ea)
        rows = []
        for chunk in ida_funcs.func_tail_iterator_t(func):
            start, end = address(chunk.start_ea), address(chunk.end_ea)
            if regex_search_any(regex, start, end):
                rows.append({"start": start, "end": end, "size": int(chunk.size()),
                             "entry": chunk.start_ea == func.start_ea})
        page = rows[offset:offset + limit]
        return {"ea": address(func.start_ea), "total": len(rows), "offset": offset,
                "count": len(page), "chunks": page}

    return read_call(ctx, collect, "idb.function_chunks")


def function_frame(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    locals_size = get_int(params, "locals_size", minimum=0, maximum=0x7FFFFFFF)
    saved_regs_size = get_int(params, "saved_regs_size", minimum=0, maximum=0xFFFF)
    args_size = get_int(params, "args_size", minimum=0, maximum=0x7FFFFFFF)
    delete = get_bool(params, "delete")
    sizes = locals_size, saved_regs_size, args_size
    resize = any(size is not None for size in sizes)
    if delete and resize:
        raise invalid_params("delete cannot be combined with frame sizes", "delete")
    call = write_call if delete or resize else read_call

    def access() -> dict[str, Any]:
        import ida_frame
        import ida_funcs

        func = function_at(ida_funcs, ea)
        exists = bool(func.get_frame_object())
        ok = True
        if delete and exists:
            ok = bool(ida_frame.del_frame(func))
        elif resize:
            current = func.frsize, func.frregs, func.argsize
            target = [old if new is None else new for old, new in zip(current, sizes)]
            operation = ida_frame.set_frame_size if exists else ida_frame.add_frame
            ok = bool(operation(func, *target))

        return {
            "ea": address(func.start_ea),
            "has_frame": bool(func.get_frame_object()),
            "size": int(ida_frame.get_frame_size(func)),
            "return_size": int(ida_frame.get_frame_retsize(func)),
            "locals_size": int(func.frsize),
            "saved_regs_size": int(func.frregs),
            "args_size": int(func.argsize),
            "ok": ok,
        }

    return call(ctx, access, "idb.function_frame")


def function_type_apply(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    decl = get_str(params, "decl", required=True)
    flags = get_int(params, "flags", minimum=0, maximum=0xFFFFFFFF)

    def mutate() -> dict[str, Any]:
        import ida_funcs
        import ida_typeinf

        start = function_at(ida_funcs, ea).start_ea
        tif = parse_tinfo(ida_typeinf, decl)
        if not tif.is_func():
            raise invalid_params("decl must describe a function prototype", "decl")
        how = ida_typeinf.TINFO_DEFINITE if flags is None else flags
        ok = bool(ida_typeinf.apply_tinfo(start, tif, how))
        return {"ea": address(start), "ok": ok}

    return write_call(ctx, mutate, "idb.function_type_apply")


def _segment_at(ida_segment: Any, ea: int) -> Any:
    segment = ida_segment.getseg(ea)
    if segment is None:
        raise RpcError(REQUEST_REJECTED, "no segment at address", {"ea": address(ea)})
    return segment


def _segment_details(ida_segment: Any, segment: Any) -> dict[str, Any]:
    return {
        "start": address(segment.start_ea),
        "end": address(segment.end_ea),
        "size": int(segment.end_ea - segment.start_ea),
        "name": ida_segment.get_segm_name(segment) or "",
        "class": ida_segment.get_segm_class(segment) or "",
        "perm": int(segment.perm),
        "bitness": int(segment.bitness),
        "type": int(segment.type),
        "sel": int(segment.sel),
        "flags": int(segment.flags),
    }


def _check_segment_range(ida_segment: Any, start: int, end: int, original: int | None = None) -> None:
    for index in range(int(ida_segment.get_segm_qty())):
        other = ida_segment.getnseg(index)
        if other.start_ea != original and start < other.end_ea and other.start_ea < end:
            raise RpcError(REQUEST_REJECTED, "segment range overlaps an existing segment",
                           {"start": address(other.start_ea), "end": address(other.end_ea)})


def segment_add(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    start = get_address(params, "start")
    end = get_address(params, "end")
    name = get_str(params, "name", required=True)
    sclass = get_str(params, "class", default="DATA")
    paragraph = get_address(params, "paragraph", required=False)
    flags = get_int(params, "flags", default=0, minimum=0, maximum=0x7FFFFFFF)
    if end <= start:
        raise invalid_params("end must be greater than start", "end")

    def mutate() -> dict[str, Any]:
        import ida_segment

        _check_segment_range(ida_segment, start, end)
        ok = bool(ida_segment.add_segm(paragraph or 0, start, end, name, sclass,
                                      flags | ida_segment.ADDSEG_QUIET))
        return {"start": address(start), "end": address(end), "ok": ok}

    return write_call(ctx, mutate, "idb.segment_add")


def segment_delete(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    flags = get_int(params, "flags", minimum=0, maximum=0x7FFFFFFF)

    def mutate() -> dict[str, Any]:
        import ida_segment

        start = _segment_at(ida_segment, ea).start_ea
        mode = ida_segment.SEGMOD_KEEP if flags is None else flags
        ok = bool(ida_segment.del_segm(start, mode | ida_segment.SEGMOD_SILENT))
        return {"start": address(start), "ok": ok}

    return write_call(ctx, mutate, "idb.segment_delete")


def segment_update(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = _comment_ea(params)
    start = get_address(params, "start", required=False)
    end = get_address(params, "end", required=False)
    name = get_str(params, "name", allow_empty=True)
    sclass = get_str(params, "class", allow_empty=True)
    bitness = get_int(params, "bitness", minimum=0, maximum=2)
    perm = get_int(params, "perm", minimum=0, maximum=7)
    flags = get_int(params, "flags", minimum=0, maximum=0x7FFFFFFF)
    require_any(params, "start", "end", "name", "class", "bitness", "perm")

    def mutate() -> dict[str, Any]:
        import ida_segment

        segment = _segment_at(ida_segment, ea)
        old_start, old_end = segment.start_ea, segment.end_ea
        new_start = old_start if start is None else start
        new_end = old_end if end is None else end
        if new_start >= new_end:
            raise invalid_params("end must be greater than start", "end")
        _check_segment_range(ida_segment, new_start, new_end, old_start)
        if new_start >= old_end or new_end <= old_start:
            raise invalid_params("new bounds must overlap the current segment", "start")

        mode = ida_segment.SEGMOD_KEEP if flags is None else flags
        mode |= ida_segment.SEGMOD_SILENT
        changes = {}
        current = old_start

        if new_end != old_end:
            changes["end"] = bool(ida_segment.set_segm_end(current, new_end, mode))
        if all(changes.values()) and new_start != old_start:
            changes["start"] = bool(ida_segment.set_segm_start(current, new_start, mode))
            if changes["start"]:
                current = new_start
        segment = _segment_at(ida_segment, current)
        for key, value, setter in (
            ("name", name, ida_segment.set_segm_name),
            ("class", sclass, ida_segment.set_segm_class),
            ("bitness", bitness, ida_segment.set_segm_addressing),
        ):
            if not all(changes.values()):
                break
            if value is not None and (key != "bitness" or value != segment.bitness):
                changes[key] = bool(setter(segment, value))
        if all(changes.values()) and perm is not None and perm != segment.perm:
            previous = segment.perm
            segment.perm = perm
            changes["perm"] = bool(ida_segment.update_segm(segment))
            if not changes["perm"]:
                segment.perm = previous

        return {**_segment_details(ida_segment, segment), "ok": all(changes.values()), "changes": changes}

    return write_call(ctx, mutate, "idb.segment_update")


def _xref_kind(params: dict[str, Any]) -> bool:
    kind = get_str(params, "kind", default="code")
    if kind not in {"code", "data"}:
        raise invalid_params("kind must be code or data", "kind")
    return kind == "code"


def xref_add(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    source = get_address(params, "from")
    target = get_address(params, "to")
    code = _xref_kind(params)
    xtype = get_int(params, "type", minimum=0, maximum=0xFF)
    user = get_bool(params, "user", default=True)

    def mutate() -> dict[str, Any]:
        import ida_xref

        default = ida_xref.fl_CN if code else ida_xref.dr_R
        flags = default if xtype is None else xtype
        if user:
            flags |= ida_xref.XREF_USER
        add = ida_xref.add_cref if code else ida_xref.add_dref
        return {"from": address(source), "to": address(target), "type": flags,
                "ok": bool(add(source, target, flags))}

    return write_call(ctx, mutate, "idb.xref_add")


def xref_delete(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    source = get_address(params, "from")
    target = get_address(params, "to")
    code = _xref_kind(params)
    expand = get_bool(params, "expand")

    def mutate() -> dict[str, Any]:
        import ida_xref

        def exists() -> bool:
            block = ida_xref.xrefblk_t()
            flags = ida_xref.XREF_FAR if code else ida_xref.XREF_DATA
            found = block.first_from(source, flags)
            while found:
                if block.to == target and bool(block.iscode) == code:
                    return True
                found = block.next_from()
            return False

        removed = False
        planned_delete = False
        if exists():
            if code:
                planned_delete = bool(ida_xref.del_cref(source, target, expand))
            else:
                ida_xref.del_dref(source, target)
            removed = not exists()
        return {"from": address(source), "to": address(target), "ok": removed,
                "target_deletion_planned": planned_delete}

    return write_call(ctx, mutate, "idb.xref_delete")
