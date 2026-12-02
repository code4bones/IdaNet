"""Operations on IDA types, prototypes and type libraries."""

from __future__ import annotations

import os
from typing import Any

from idasrv.api._shared import (
    details_to_dict,
    function_details,
    make_funcarg,
    parse_tinfo,
    read_call,
    require_any,
    resolve_tinfo,
    save_named_tinfo,
    tinfo_code,
    tinfo_summary,
    write_call,
)
from idasrv.errors import REQUEST_REJECTED, RpcError, invalid_params
from idasrv.util import MAX_U64, address, filter_rows, get_address, get_bool, get_int, get_regex, get_str

MAX_U32 = 0xFFFFFFFF


def _libraries(root: Any):
    stack = [root]
    seen = set()
    while stack:
        til = stack.pop()
        if til.name in seen:
            continue
        seen.add(til.name)
        yield til
        stack.extend(til.base(index) for index in reversed(range(int(til.nbases))))


def _library(ti: Any, name: str | None) -> Any:
    local = ti.get_idati()
    if name is None:
        return local
    for til in _libraries(local):
        if til.name == name:
            return til
    raise RpcError(REQUEST_REJECTED, "type library not loaded", {"library": name})


def _til_dict(til: Any) -> dict[str, Any]:
    return {"name": til.name, "description": til.desc, "base_count": int(til.nbases)}


def _type_dict(ti: Any, tif: Any, name: str | None = None) -> dict[str, Any]:
    name = name if name is not None else tif.get_type_name() or ""
    result = {"name": name, **tinfo_summary(tif)}
    if name:
        flags = ti.PRTYPE_1LINE | ti.PRTYPE_DEF | ti.PRTYPE_SEMI
        result["decl"] = ti.print_tinfo("", 0, 0, flags, tif, name, "") or result["decl"]
    return result


def _udt_details(ti: Any, tif: Any) -> Any:
    details = ti.udt_type_data_t()
    if not tif.get_udt_details(details):
        raise RpcError(REQUEST_REJECTED, "type is not a structure or union")
    return details


def _enum_details(ti: Any, tif: Any) -> Any:
    details = ti.enum_type_data_t()
    if not tif.get_enum_details(details):
        raise RpcError(REQUEST_REJECTED, "type is not an enum")
    return details


def _enum_options(tif: Any, details: Any) -> dict[str, Any]:
    return {
        "width": int(tif.get_enum_width()),
        "signed": bool(tif.is_signed()),
        "bitmask": bool(tif.is_bitmask_enum()),
        "radix": int(details.get_enum_radix()),
        "display_signed": bool(details.is_number_signed()),
    }


def _full_type(ti: Any, tif: Any) -> dict[str, Any]:
    result = _type_dict(ti, tif)
    if tif.is_udt():
        result["members"] = [
            {"index": index, "name": m.name, "offset_bits": int(m.offset), "size_bits": int(m.size),
             "type": tinfo_summary(m.type), "comment": m.cmt}
            for index, m in enumerate(_udt_details(ti, tif))
        ]
    elif tif.is_enum():
        details = _enum_details(ti, tif)
        result["options"] = _enum_options(tif, details)
        result["members"] = [
            {"index": index, "name": m.name, "value": int(m.value), "comment": m.cmt}
            for index, m in enumerate(details)
        ]
    elif tif.is_func():
        result["prototype"] = details_to_dict(ti, function_details(ti, tif))
    return result


def _paging(params: dict[str, Any]) -> tuple[int, int]:
    return (get_int(params, "offset", default=0, minimum=0),
            get_int(params, "limit", default=1000, minimum=1, maximum=10000))


def _page(key: str, rows: list[dict[str, Any]], offset: int, limit: int) -> dict[str, Any]:
    page = rows[offset:offset + limit]
    return {"total": len(rows), "offset": offset, "count": len(page), key: page}


def list_types(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    library = get_str(params, "library")
    name_regex = get_regex(params, "name_regex")
    kind_regex = get_regex(params, "kind_regex")
    decl_regex = get_regex(params, "decl_regex")
    offset, limit = _paging(params)

    def collect() -> dict[str, Any]:
        import ida_typeinf as ti

        til = _library(ti, library)
        rows = []
        for name in til.type_names:
            if name_regex is not None and not name_regex.search(name):
                continue
            tif = til.get_named_type(name)
            if tif is not None:
                rows.append(_type_dict(ti, tif, name))
        filtered = filter_rows(rows, kind=kind_regex, decl=decl_regex)
        return {"library": til.name, **_page("types", filtered, offset, limit)}

    return read_call(ctx, collect, "types.list")


def get(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = get_str(params, "name")
    ordinal = get_int(params, "ordinal", minimum=1, maximum=MAX_U32)
    library = get_str(params, "library")
    if (name is None) == (ordinal is None):
        raise invalid_params("specify one of name or ordinal", "name")

    def collect() -> dict[str, Any]:
        import ida_typeinf as ti

        til = _library(ti, library)
        tif = til.get_named_type(name) if name is not None else til.get_numbered_type(ordinal)
        if tif is None:
            data = {"name": name} if name is not None else {"ordinal": ordinal}
            raise RpcError(REQUEST_REJECTED, "type not found", data)
        return {"library": til.name, **_full_type(ti, tif)}

    return read_call(ctx, collect, "types.get")


def declare(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    decl = get_str(params, "decl", required=True)
    flags = get_int(params, "flags", default=0, minimum=0, maximum=MAX_U32)

    def mutate() -> dict[str, Any]:
        import ida_typeinf as ti

        if flags & ti.HTI_FIL:
            raise invalid_params("decl must contain inline declarations", "flags")
        errors = int(ti.parse_decls(ti.get_idati(), decl, None, flags | ti.HTI_NER))
        return {"ok": errors == 0, "errors": errors}

    return write_call(ctx, mutate, "types.declare")


def typedef(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    decl = get_str(params, "decl", required=True)
    replace = get_bool(params, "replace")
    if decl.split(maxsplit=1)[:1] != ["typedef"]:
        raise invalid_params("decl must start with typedef", "decl")

    def mutate() -> dict[str, Any]:
        import ida_typeinf as ti

        tif = ti.tinfo_t()
        name = ti.parse_decl(tif, ti.get_idati(), decl, ti.PT_SIL | ti.PT_TYP)
        if not name or tif.empty():
            raise RpcError(REQUEST_REJECTED, "typedef declaration was rejected")
        save_named_tinfo(ti, tif, name, flags=ti.NTF_REPLACE if replace else 0)
        return {"ok": True, **_type_dict(ti, resolve_tinfo(ti, name))}

    return write_call(ctx, mutate, "types.typedef")


def _type_input(params: dict[str, Any]) -> tuple[str | None, str | None]:
    decl = get_str(params, "decl")
    name = get_str(params, "name")
    if (decl is None) == (name is None):
        raise invalid_params("specify one of decl or name", "decl")
    return decl, name


def _input_type(ti: Any, decl: str | None, name: str | None) -> Any:
    return parse_tinfo(ti, decl) if decl is not None else resolve_tinfo(ti, name)


def apply(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params)
    decl, name = _type_input(params)
    flags = get_int(params, "flags", minimum=0, maximum=MAX_U32)

    def mutate() -> dict[str, Any]:
        import ida_typeinf as ti

        tif = _input_type(ti, decl, name)
        how = ti.TINFO_DEFINITE if flags is None else flags
        return {"ea": address(ea), "ok": bool(ti.apply_tinfo(ea, tif, how))}

    return write_call(ctx, mutate, "types.apply")


def delete(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = get_str(params, "name", required=True)

    def mutate() -> dict[str, Any]:
        import ida_typeinf as ti

        return {"name": name, "ok": bool(ti.del_named_type(ti.get_idati(), name, ti.NTF_TYPE))}

    return write_call(ctx, mutate, "types.delete")


def _member_index(params: dict[str, Any], details: Any) -> int:
    index = get_int(params, "index", minimum=0, maximum=MAX_U32)
    member = get_str(params, "member")
    if (index is None) == (member is None):
        raise invalid_params("specify one of index or member", "index")
    if index is None:
        for index, item in enumerate(details):
            if item.name == member:
                return index
        raise RpcError(REQUEST_REJECTED, "member not found", {"member": member})
    if index >= len(details):
        raise invalid_params("member index is out of range", "index")
    return index


def _working_copy(tif: Any) -> Any:
    if tif.is_typeref() and not tif.detach():
        raise RpcError(REQUEST_REJECTED, "failed to detach type for editing")
    return tif


def _edit_named_type(
    ctx: Any, params: dict[str, Any], method: str, edit: Any, *, enum: bool = False,
) -> dict[str, Any]:
    name = get_str(params, "name", required=True)

    def mutate() -> dict[str, Any]:
        import ida_typeinf as ti

        tif = resolve_tinfo(ti, name)
        details = _enum_details(ti, tif) if enum else _udt_details(ti, tif)
        _working_copy(tif)
        try:
            edit(ti, tif, details)
        except ValueError as exc:
            raise RpcError(REQUEST_REJECTED, str(exc)) from exc
        save_named_tinfo(ti, tif, name, flags=ti.NTF_REPLACE)
        return {"ok": True, **_full_type(ti, resolve_tinfo(ti, name))}

    return write_call(ctx, mutate, "types." + method)


def member_add(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    member = get_str(params, "member", required=True)
    decl = get_str(params, "decl", required=True)
    offset = get_int(params, "offset_bits", minimum=0, maximum=MAX_U64)
    comment = get_str(params, "comment", default="", allow_empty=True)

    def edit(ti: Any, tif: Any, details: Any) -> None:
        member_type = parse_tinfo(ti, decl)
        end = max((int(row.offset) + int(row.size) for row in details), default=0)
        offset_bits = (0 if tif.is_union() else end) if offset is None else offset
        field = ti.udm_t(member, member_type, offset_bits)
        field.cmt = comment
        tinfo_code(ti, tif.add_udm(field), "failed to add member")

    return _edit_named_type(ctx, params, "member_add", edit)


def member_update(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    new_name = get_str(params, "new_name")
    decl = get_str(params, "decl")
    comment = get_str(params, "comment", allow_empty=True)
    require_any(params, "new_name", "decl", "comment")

    def edit(ti: Any, tif: Any, details: Any) -> None:
        index = _member_index(params, details)
        if decl is not None:
            new_type = parse_tinfo(ti, decl)
            tinfo_code(ti, tif.set_udm_type(index, new_type), "failed to set member type")
        if new_name is not None and new_name != details[index].name:
            tinfo_code(ti, tif.rename_udm(index, new_name), "failed to rename member")
        if comment is not None:
            tinfo_code(ti, tif.set_udm_cmt(index, comment), "failed to set member comment")

    return _edit_named_type(ctx, params, "member_update", edit)


def member_delete(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    def edit(ti: Any, tif: Any, details: Any) -> None:
        tinfo_code(ti, tif.del_udm(_member_index(params, details)), "failed to delete member")

    return _edit_named_type(ctx, params, "member_delete", edit)


def _enum_settings(params: dict[str, Any]) -> dict[str, Any]:
    width = get_int(params, "width", minimum=0, maximum=64)
    if width is not None and width not in {0, 1, 2, 4, 8, 16, 32, 64}:
        raise invalid_params("width must be zero or a power of two through 64", "width")
    radix = get_int(params, "radix", minimum=1, maximum=16)
    if radix is not None and radix not in {1, 2, 4, 8, 10, 16}:
        raise invalid_params("unsupported enum display radix", "radix")
    options = {
        "width": width,
        "signed": get_bool(params, "signed") if params.get("signed") is not None else None,
        "bitmask": get_bool(params, "bitmask") if params.get("bitmask") is not None else None,
        "radix": radix,
        "display_signed": get_bool(params, "display_signed") if params.get("display_signed") is not None else None,
    }
    return {key: value for key, value in options.items() if value is not None}


def _set_enum_options(ti: Any, tif: Any, details: Any, options: dict[str, Any]) -> None:
    if "width" in options:
        tinfo_code(ti, tif.set_enum_width(options["width"]), "failed to set enum width")
    if "signed" in options:
        sign = ti.type_signed if options["signed"] else ti.type_unsigned
        tinfo_code(ti, tif.set_enum_sign(sign), "failed to set enum sign")
    if "bitmask" in options:
        mode = tif.ENUMBM_ON if options["bitmask"] else tif.ENUMBM_OFF
        tinfo_code(ti, tif.set_enum_is_bitmask(mode), "failed to set enum bitmask mode")
    if "radix" in options or "display_signed" in options:
        radix = options.get("radix", details.get_enum_radix())
        signed = options.get("display_signed", details.is_number_signed())
        tinfo_code(ti, tif.set_enum_radix(radix, signed), "failed to set enum display options")


def enum_create(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = get_str(params, "name", required=True)
    replace = get_bool(params, "replace")
    options = _enum_settings(params)

    def mutate() -> dict[str, Any]:
        import ida_typeinf as ti

        tif = ti.tinfo_t()
        details = ti.enum_type_data_t()
        if not tif.create_enum(details):
            raise RpcError(REQUEST_REJECTED, "failed to create enum")
        _set_enum_options(ti, tif, details, options)
        save_named_tinfo(ti, tif, name, flags=ti.NTF_REPLACE if replace else 0)
        return {"ok": True, **_full_type(ti, resolve_tinfo(ti, name))}

    return write_call(ctx, mutate, "types.enum_create")


def _enum_value(params: dict[str, Any], *, required: bool = False) -> int | None:
    value = get_int(params, "value", required=required, minimum=-(1 << 63), maximum=MAX_U64)
    return value & MAX_U64 if value is not None else None


def enum_member_add(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    member = get_str(params, "member", required=True)
    value = _enum_value(params, required=True)
    comment = get_str(params, "comment", default="", allow_empty=True)
    mask = get_int(params, "mask", default=MAX_U64, minimum=0, maximum=MAX_U64)

    def edit(ti: Any, tif: Any, details: Any) -> None:
        tinfo_code(ti, tif.add_edm(ti.edm_t(member, value, comment), mask), "failed to add enum member")

    return _edit_named_type(ctx, params, "enum_member_add", edit, enum=True)


def _enum_member_mask(ti: Any, details: Any, index: int) -> int:
    cursor = 0
    for size in details.group_sizes:
        if cursor <= index < cursor + size:
            return int(details[cursor].value) if size > 1 else ti.DEFMASK64
        cursor += size
    return ti.DEFMASK64


def enum_member_update(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    new_name = get_str(params, "new_name")
    value = _enum_value(params)
    mask = get_int(params, "mask", minimum=0, maximum=MAX_U64)
    comment = get_str(params, "comment", allow_empty=True)
    require_any(params, "new_name", "value", "mask", "comment")

    def edit(ti: Any, tif: Any, details: Any) -> None:
        index = _member_index(params, details)
        if new_name is not None and new_name != details[index].name:
            tinfo_code(ti, tif.rename_edm(index, new_name), "failed to rename enum member")
        if comment is not None:
            tinfo_code(ti, tif.set_edm_cmt(index, comment), "failed to set enum member comment")
        if value is not None or mask is not None:
            new_value = int(details[index].value) if value is None else value
            new_mask = _enum_member_mask(ti, details, index) if mask is None else mask
            tinfo_code(ti, tif.edit_edm(index, new_value, new_mask), "failed to edit enum member")

    return _edit_named_type(ctx, params, "enum_member_update", edit, enum=True)


def enum_member_delete(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    def edit(ti: Any, tif: Any, details: Any) -> None:
        tinfo_code(ti, tif.del_edm(_member_index(params, details)), "failed to delete enum member")

    return _edit_named_type(ctx, params, "enum_member_delete", edit, enum=True)


def enum_options(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    options = _enum_settings(params)
    if options:
        return _edit_named_type(ctx, params, "enum_options",
                                lambda ti, tif, details: _set_enum_options(ti, tif, details, options), enum=True)
    name = get_str(params, "name", required=True)

    def collect() -> dict[str, Any]:
        import ida_typeinf as ti

        tif = resolve_tinfo(ti, name)
        _enum_details(ti, tif)
        return {"ok": True, **_full_type(ti, tif)}

    return read_call(ctx, collect, "types.enum_options")


def _address_type(ti: Any, nalt: Any, ea: int) -> Any:
    tif = ti.tinfo_t()
    return tif if nalt.get_tinfo(tif, ea) else None


def _address_prototype(ti: Any, nalt: Any, ea: int) -> Any:
    tif = _address_type(ti, nalt, ea)
    if tif is None or not tif.is_func():
        raise RpcError(REQUEST_REJECTED, "no function prototype at address", {"ea": address(ea)})
    return tif


def _prototype_dict(ti: Any, tif: Any, ea: int) -> dict[str, Any]:
    return {"ea": address(ea), "type": tinfo_summary(tif),
            **details_to_dict(ti, function_details(ti, tif))}


def prototype_get(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params)

    def collect() -> dict[str, Any]:
        import ida_nalt
        import ida_typeinf as ti

        return _prototype_dict(ti, _address_prototype(ti, ida_nalt, ea), ea)

    return read_call(ctx, collect, "types.prototype_get")


def _apply_prototype(ti: Any, tif: Any, ea: int) -> dict[str, Any]:
    if not tif.is_func():
        raise invalid_params("decl must describe a function prototype", "decl")
    if not ti.apply_tinfo(ea, tif, ti.TINFO_DEFINITE):
        raise RpcError(REQUEST_REJECTED, "failed to apply function prototype", {"ea": address(ea)})
    return {"ok": True, **_prototype_dict(ti, tif, ea)}


def prototype_set(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params)
    decl = get_str(params, "decl", required=True)
    cc = get_int(params, "call_convention", minimum=0, maximum=MAX_U32)

    def mutate() -> dict[str, Any]:
        import ida_typeinf as ti

        tif = parse_tinfo(ti, decl)
        if cc is not None:
            function_details(ti, tif)
            tinfo_code(ti, tif.set_func_cc(cc), "failed to set calling convention")
        return _apply_prototype(ti, tif, ea)

    return write_call(ctx, mutate, "types.prototype_set")


def _edit_prototype(ctx: Any, params: dict[str, Any], method: str, edit: Any) -> dict[str, Any]:
    ea = get_address(params)

    def mutate() -> dict[str, Any]:
        import ida_nalt
        import ida_typeinf as ti

        tif = _working_copy(_address_prototype(ti, ida_nalt, ea))
        details = function_details(ti, tif)
        edit(ti, tif, details)
        return _apply_prototype(ti, tif, ea)

    return write_call(ctx, mutate, "types." + method)


def _arg_index(params: dict[str, Any], details: Any, *, append: bool = False) -> int:
    index = get_int(params, "index", required=not append, default=len(details), minimum=0)
    if index >= len(details) + int(append):
        raise invalid_params("argument index is out of range", "index")
    return index


def arg_add(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = get_str(params, "name", required=True)
    decl = get_str(params, "decl", required=True)
    comment = get_str(params, "comment", default="", allow_empty=True)

    def edit(ti: Any, tif: Any, details: Any) -> None:
        index = _arg_index(params, details, append=True)
        arg = make_funcarg(ti, name, parse_tinfo(ti, decl), comment=comment)
        tinfo_code(ti, tif.add_funcarg(arg, 0, index), "failed to add argument")

    return _edit_prototype(ctx, params, "arg_add", edit)


def arg_update(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = get_str(params, "name", allow_empty=True)
    decl = get_str(params, "decl")
    comment = get_str(params, "comment", allow_empty=True)
    require_any(params, "name", "decl", "comment")

    def edit(ti: Any, tif: Any, details: Any) -> None:
        index = _arg_index(params, details)
        if decl is not None:
            tinfo_code(ti, tif.set_funcarg_type(index, parse_tinfo(ti, decl)), "failed to set argument type")
        if name is not None and name != details[index].name:
            tinfo_code(ti, tif.rename_funcarg(index, name), "failed to rename argument")
        if comment is not None:
            current = function_details(ti, tif)
            current[index].cmt = comment
            if not tif.create_func(current):
                raise RpcError(REQUEST_REJECTED, "failed to update argument comment")

    return _edit_prototype(ctx, params, "arg_update", edit)


def arg_delete(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    def edit(ti: Any, tif: Any, details: Any) -> None:
        tinfo_code(ti, tif.del_funcarg(_arg_index(params, details)), "failed to delete argument")

    return _edit_prototype(ctx, params, "arg_delete", edit)


def til_list(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    offset, limit = _paging(params)
    name = get_regex(params, "name_regex")
    description = get_regex(params, "description_regex")

    def collect() -> dict[str, Any]:
        import ida_typeinf as ti

        root = ti.get_idati()
        rows = [{**_til_dict(til), "local": til.name == root.name} for til in _libraries(root)]
        return _page("libraries", filter_rows(rows, name=name, description=description), offset, limit)

    return read_call(ctx, collect, "types.til_list")


def til_add(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = get_str(params, "name", required=True)
    flags = get_int(params, "flags", default=0, minimum=0, maximum=MAX_U32)

    def mutate() -> dict[str, Any]:
        import ida_typeinf as ti

        status = int(ti.add_til(name, flags | ti.ADDTIL_SILENT))
        return {"name": name, "status": status, "ok": status in {ti.ADDTIL_OK, ti.ADDTIL_COMP}}

    return write_call(ctx, mutate, "types.til_add")


def til_delete(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = get_str(params, "name", required=True)

    def mutate() -> dict[str, Any]:
        import ida_typeinf as ti

        return {"name": name, "ok": bool(ti.del_til(name))}

    return write_call(ctx, mutate, "types.til_delete")


def til_load(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = get_str(params, "name", required=True)
    directory = get_str(params, "directory")

    def collect() -> dict[str, Any]:
        import ida_typeinf as ti

        path = os.path.abspath(os.path.join(directory, name)) if directory else name
        try:
            til = ti.load_til(path)
        except RuntimeError as exc:
            raise RpcError(REQUEST_REJECTED, str(exc), {"name": name}) from exc
        if til is None:
            raise RpcError(REQUEST_REJECTED, "failed to load type library", {"name": name})
        try:
            return _til_dict(til)
        finally:
            ti.free_til(til)

    return read_call(ctx, collect, "types.til_load")


def til_store(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = get_str(params, "name", required=True)
    directory = get_str(params, "directory")
    library = get_str(params, "library")

    def mutate() -> dict[str, Any]:
        import ida_typeinf as ti

        til = _library(ti, library)
        ti.compact_til(til)
        path = os.path.abspath(os.path.join(directory, name)) if directory else name
        return {"library": til.name, "name": name, "ok": bool(ti.store_til(til, None, path))}

    return write_call(ctx, mutate, "types.til_store")


def get_at(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params)

    def collect() -> dict[str, Any]:
        import ida_nalt
        import ida_typeinf as ti

        tif = _address_type(ti, ida_nalt, ea)
        return {"ea": address(ea), "type": _full_type(ti, tif) if tif is not None else None}

    return read_call(ctx, collect, "types.get_at")


def set_at(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params)
    decl, name = _type_input(params)

    def mutate() -> dict[str, Any]:
        import ida_nalt
        import ida_typeinf as ti

        tif = _input_type(ti, decl, name)
        return {"ea": address(ea), "ok": bool(ida_nalt.set_tinfo(ea, tif))}

    return write_call(ctx, mutate, "types.set_at")
