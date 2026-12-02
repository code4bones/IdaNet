"""Operations on Hex-Rays decompilation results and user metadata."""

from __future__ import annotations

from typing import Any

from idasrv.api._hexrays_ir import MICROCODE_MATURITIES, MicrocodePage, ctree_page, ir_address
from idasrv.api._shared import (
    cfunc_for_ea,
    details_to_dict,
    function_at,
    function_details,
    parse_tinfo,
    read_call,
    tinfo_summary,
    write_call,
)
from idasrv.errors import REQUEST_REJECTED, RpcError, invalid_params
from idasrv.util import address, filter_rows, get_address, get_bool, get_int, get_regex, get_str


def _available(hx: Any) -> None:
    if not hx.init_hexrays_plugin():
        raise RpcError(REQUEST_REJECTED, "Hex-Rays decompiler is not available")


def status(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    def collect() -> dict[str, Any]:
        try:
            import ida_hexrays as hx
        except ImportError:
            return {"available": False, "version": None}
        available = bool(hx.init_hexrays_plugin())
        return {"available": available, "version": hx.get_hexrays_version() if available else None}

    return read_call(ctx, collect, "hexrays.status")


def _decompiler() -> Any:
    try:
        import ida_hexrays
    except ImportError as exc:
        raise RpcError(REQUEST_REJECTED, "Hex-Rays decompiler is not available") from exc
    return ida_hexrays


def ctree(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params)
    offset = get_int(params, "offset", default=0, minimum=0)
    limit = get_int(params, "limit", default=250, minimum=1, maximum=1000)
    op = get_regex(params, "op_regex")
    ea_filter = get_regex(params, "address_regex")

    def collect() -> dict[str, Any]:
        import ida_funcs

        hx = _decompiler()
        start, cfunc = cfunc_for_ea(ida_funcs, hx, ea)
        return {"ea": address(start), **ctree_page(hx, cfunc, offset, limit, op, ea_filter)}

    return read_call(ctx, collect, "hexrays.ctree")


def microcode(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params)
    maturity = get_str(params, "maturity", default="lvars", allow_empty=True)
    if maturity not in MICROCODE_MATURITIES:
        raise invalid_params("maturity must be one of " + ", ".join(MICROCODE_MATURITIES), "maturity")
    block_id = get_int(params, "block_id", minimum=0)
    offset = get_int(params, "offset", default=0, minimum=0)
    limit = get_int(params, "limit", default=8, minimum=1, maximum=64)
    insn_offset = get_int(params, "instruction_offset", default=0, minimum=0)
    insn_limit = get_int(params, "instruction_limit", default=64, minimum=1, maximum=512)
    ea_filter = get_regex(params, "address_regex")
    block_filter = get_regex(params, "block_regex")
    op = get_regex(params, "op_regex")

    def collect() -> dict[str, Any]:
        import ida_funcs

        hx = _decompiler()
        _available(hx)
        func = function_at(ida_funcs, ea)
        start = address(func.start_ea)
        failure = hx.hexrays_failure_t()
        stage = getattr(hx, "MMAT_" + maturity.upper())
        mba = hx.gen_microcode(hx.mba_ranges_t(func), failure, None, hx.DECOMP_NO_WAIT, stage)
        if mba is None:
            raise RpcError(REQUEST_REJECTED, "microcode generation failed",
                           {"ea": start, "maturity": maturity, "failure": failure.desc()})
        if block_id is not None and block_id >= mba.qty:
            raise invalid_params("block_id is out of range for this maturity", "block_id")
        if mba.maturity < hx.MMAT_LOCOPT:
            # IDA does not build the CFG at the two earliest maturities.
            status = int(mba.build_graph())
            if status != hx.MERR_OK:
                raise RpcError(REQUEST_REJECTED, "microcode graph construction failed",
                               {"ea": start, "maturity": maturity, "status": status})
        page = MicrocodePage(hx, mba).collect(
            block_id, offset, limit, insn_offset, insn_limit, ea_filter, block_filter, op,
        )
        return {"ea": start, **page}

    return read_call(ctx, collect, "hexrays.microcode")


def decompile_info(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params)

    def collect() -> dict[str, Any]:
        import ida_funcs
        import ida_typeinf as ti

        start, cfunc = cfunc_for_ea(ida_funcs, _decompiler(), ea)
        tif = ti.tinfo_t()
        prototype = None
        if cfunc.get_func_type(tif):
            prototype = {"type": tinfo_summary(tif), **details_to_dict(ti, function_details(ti, tif))}
        warnings = [
            {"ea": ir_address(int(warning.ea)), "id": int(warning.id), "text": warning.text}
            for warning in cfunc.get_warnings()
        ]
        return {
            "ea": address(start),
            "prototype": prototype,
            "lvar_count": len(cfunc.get_lvars()),
            "line_count": len(cfunc.get_pseudocode()),
            "warnings": warnings,
        }

    return read_call(ctx, collect, "hexrays.decompile_info")


def _lvar_dict(index: int, lvar: Any) -> dict[str, Any]:
    tif = lvar.type()
    return {
        "index": index,
        "name": lvar.name,
        "comment": lvar.cmt,
        "type": tinfo_summary(tif) if not tif.empty() else None,
        "width": int(lvar.width),
        "def_ea": ir_address(int(lvar.defea)),
        "argument": bool(lvar.is_arg_var),
        "result": bool(lvar.is_result_var),
        "user_name": bool(lvar.has_user_name),
        "user_type": bool(lvar.has_user_type),
    }


def lvars(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params)
    offset = get_int(params, "offset", default=0, minimum=0)
    limit = get_int(params, "limit", default=1000, minimum=1, maximum=10000)
    name = get_regex(params, "name_regex")
    comment = get_regex(params, "comment_regex")
    type_decl = get_regex(params, "type_regex")
    def_ea = get_regex(params, "address_regex")

    def collect() -> dict[str, Any]:
        import ida_funcs

        start, cfunc = cfunc_for_ea(ida_funcs, _decompiler(), ea)
        rows = [_lvar_dict(index, lvar) for index, lvar in enumerate(cfunc.get_lvars())]
        rows = filter_rows(rows, name=name, comment=comment, def_ea=def_ea)
        if type_decl is not None:
            rows = [row for row in rows if row["type"] and type_decl.search(row["type"]["decl"])]
        page = rows[offset:offset + limit]
        return {"ea": address(start), "total": len(rows), "offset": offset, "count": len(page), "lvars": page}

    return read_call(ctx, collect, "hexrays.lvars")


def _modify_lvar(
    ctx: Any, params: dict[str, Any], method: str, flag: str, field: str, value: str,
) -> dict[str, Any]:
    ea = get_address(params)
    index = get_int(params, "index", minimum=0)
    name = get_str(params, "name", allow_empty=True)
    if (name is None) == (index is None):
        raise invalid_params("specify one of index or name", "index")

    def mutate() -> dict[str, Any]:
        import ida_funcs

        hx = _decompiler()
        start, cfunc = cfunc_for_ea(ida_funcs, hx, ea)
        variables = cfunc.get_lvars()
        if index is None:
            matches = [i for i, lvar in enumerate(variables) if lvar.name == name]
            if len(matches) != 1:
                message = "local variable not found" if not matches else "local variable name is ambiguous"
                raise RpcError(REQUEST_REJECTED, message, {"name": name, "indices": matches})
            selected = matches[0]
        else:
            if index >= len(variables):
                raise invalid_params("local variable index is out of range", "index")
            selected = index
        lvar = variables[selected]
        info = hx.lvar_saved_info_t()
        info.ll = lvar
        if field == "type":
            import ida_typeinf

            info.type = parse_tinfo(ida_typeinf, value)
        else:
            setattr(info, field, value)
        old_name = lvar.name
        ok = bool(hx.modify_user_lvar_info(start, getattr(hx, flag), info))
        if ok:
            hx.mark_cfunc_dirty(start)
        return {"ea": address(start), "index": selected, "name": old_name, "ok": ok}

    return write_call(ctx, mutate, "hexrays." + method)


def lvar_rename(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = get_str(params, "new_name", required=True)
    return _modify_lvar(ctx, params, "lvar_rename", "MLI_NAME", "name", name)


def lvar_type_set(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    decl = get_str(params, "decl", required=True)
    return _modify_lvar(ctx, params, "lvar_type_set", "MLI_TYPE", "type", decl)


def lvar_comment_set(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    comment = get_str(params, "comment", required=True, allow_empty=True)
    return _modify_lvar(ctx, params, "lvar_comment_set", "MLI_CMT", "cmt", comment)


def _comment(ctx: Any, params: dict[str, Any], *, edit: bool) -> dict[str, Any]:
    ea = get_address(params)
    comment_ea = get_address(params, "comment_ea", required=False)
    itp = get_int(params, "itp", minimum=0, maximum=0x7FFFFFFF)
    comment = get_str(params, "comment", required=True, allow_empty=True) if edit else None

    def access() -> dict[str, Any]:
        import ida_funcs

        hx = _decompiler()
        start, cfunc = cfunc_for_ea(ida_funcs, hx, ea)
        location = hx.treeloc_t()
        location.ea = start if comment_ea is None else comment_ea
        location.itp = hx.ITP_SEMI if itp is None else itp
        if edit:
            cfunc.set_user_cmt(location, comment)
            cfunc.save_user_cmts()
            cfunc.refresh_func_ctext()
        text = cfunc.get_user_cmt(location, hx.RETRIEVE_ALWAYS) or ""
        return {"ea": address(start), "comment_ea": address(location.ea), "itp": int(location.itp), "comment": text}

    if edit:
        return write_call(ctx, access, "hexrays.comment_set")
    return read_call(ctx, access, "hexrays.comment_get")


def comment_get(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    return _comment(ctx, params, edit=False)


def comment_set(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    return _comment(ctx, params, edit=True)


def cache_has(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params)

    def collect() -> dict[str, Any]:
        import ida_funcs

        hx = _decompiler()
        _available(hx)
        start = function_at(ida_funcs, ea).start_ea
        return {"ea": address(start), "cached": bool(hx.has_cached_cfunc(start))}

    return read_call(ctx, collect, "hexrays.cache_has")


def cache_invalidate(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params)
    close_views = get_bool(params, "close_views")

    def mutate() -> dict[str, Any]:
        import ida_funcs

        hx = _decompiler()
        _available(hx)
        start = function_at(ida_funcs, ea).start_ea
        return {"ea": address(start), "invalidated": bool(hx.mark_cfunc_dirty(start, close_views))}

    return write_call(ctx, mutate, "hexrays.cache_invalidate")


def cache_clear(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    def mutate() -> dict[str, Any]:
        hx = _decompiler()
        _available(hx)
        hx.clear_cached_cfuncs()
        return {"ok": True}

    return write_call(ctx, mutate, "hexrays.cache_clear")
