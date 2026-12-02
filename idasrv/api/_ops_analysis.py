"""Operations on the database lifecycle and autoanalysis queues."""

from __future__ import annotations

from typing import Any

from idasrv.api._shared import function_at, read_call, write_call
from idasrv.errors import invalid_params
from idasrv.util import address, get_address, get_bool, get_int, get_str

CURRENT_SAVE_FLAGS = 0xFFFFFFFF


def _required_bool(params: dict[str, Any], key: str) -> bool:
    if params.get(key) is None:
        raise invalid_params("missing required parameter %r" % key, key)
    return get_bool(params, key)


def _range(params: dict[str, Any], *, optional: bool = False) -> tuple[int | None, int | None]:
    start = get_address(params, "start", required=not optional)
    end = get_address(params, "end", required=not optional)
    if start is not None and end is not None and end <= start:
        raise invalid_params("end must be greater than start", "end")
    return start, end


def save(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    path = get_str(params, "path")
    flags = get_int(params, "flags", default=-1, minimum=-1, maximum=0x7FFFFFFF)

    def mutate() -> dict[str, Any]:
        import ida_loader

        # IDAPython 9.2 passes flags to SWIG as uint32, including the default sentinel.
        effective_flags = CURRENT_SAVE_FLAGS if flags == -1 else flags
        ok = bool(ida_loader.save_database(path, effective_flags))
        return {"path": path or ida_loader.get_path(ida_loader.PATH_TYPE_IDB), "ok": ok}

    return write_call(ctx, mutate, "analysis.save", 120.0)


def reload(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    path = get_str(params, "path", required=True)
    remote = _required_bool(params, "is_remote")

    def mutate() -> dict[str, Any]:
        import ida_loader

        return {"path": path, "is_remote": remote, "ok": bool(ida_loader.reload_file(path, remote))}

    return write_call(ctx, mutate, "analysis.reload", 120.0)


def flush(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    def mutate() -> dict[str, Any]:
        import ida_loader

        return {"status": int(ida_loader.flush_buffers())}

    return write_call(ctx, mutate, "analysis.flush")


def undo(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    def mutate() -> dict[str, Any]:
        import ida_undo

        return {"ok": bool(ida_undo.perform_undo())}

    return write_call(ctx, mutate, "analysis.undo")


def redo(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    def mutate() -> dict[str, Any]:
        import ida_undo

        return {"ok": bool(ida_undo.perform_redo())}

    return write_call(ctx, mutate, "analysis.redo")


def undo_point(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    label = get_str(params, "label", default="IdaNet")

    def mutate() -> dict[str, Any]:
        import ida_undo

        return {"label": label, "ok": bool(ida_undo.create_undo_point("IdaNet", label))}

    return write_call(ctx, mutate, "analysis.undo_point")


def auto_wait(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    def mutate() -> dict[str, Any]:
        import ida_auto

        return {"ok": bool(ida_auto.auto_wait())}

    return write_call(ctx, mutate, "analysis.auto_wait", 120.0)


def auto_wait_range(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    start, end = _range(params)

    def mutate() -> dict[str, Any]:
        import ida_auto

        steps = int(ida_auto.auto_wait_range(start, end))
        return {"start": address(start), "end": address(end), "steps": steps, "ok": steps >= 0}

    return write_call(ctx, mutate, "analysis.auto_wait_range", 120.0)


def plan_and_wait(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    start, end = _range(params)
    final_pass = get_bool(params, "final_pass", default=True)

    def mutate() -> dict[str, Any]:
        import ida_auto

        return {"start": address(start), "end": address(end),
                "ok": bool(ida_auto.plan_and_wait(start, end, final_pass))}

    return write_call(ctx, mutate, "analysis.plan_and_wait", 120.0)


def busy(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    def collect() -> dict[str, Any]:
        import ida_ida

        return {"busy": bool(ida_ida.is_database_busy())}

    return read_call(ctx, collect, "analysis.busy")


def _db_flag(params: dict[str, Any]) -> int:
    return get_int(params, "flag", required=True, minimum=1, maximum=0x7FFFFFFF)


def db_flag_get(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    flag = _db_flag(params)

    def collect() -> dict[str, Any]:
        import ida_loader

        return {"flag": flag, "enabled": bool(ida_loader.is_database_flag(flag))}

    return read_call(ctx, collect, "analysis.db_flag_get")


def db_flag_set(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    flag = _db_flag(params)
    enabled = _required_bool(params, "enabled")

    def mutate() -> dict[str, Any]:
        import ida_loader

        ida_loader.set_database_flag(flag, enabled)
        return {"flag": flag, "enabled": bool(ida_loader.is_database_flag(flag))}

    return write_call(ctx, mutate, "analysis.db_flag_set")


def function_reanalyze(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params)
    start, end = _range(params, optional=True)
    analyze_parents = get_bool(params, "analyze_parents", default=True)

    def mutate() -> dict[str, Any]:
        import ida_funcs
        from ida_idaapi import BADADDR

        chunk = ida_funcs.get_fchunk(ea)
        if chunk is None:
            chunk = function_at(ida_funcs, ea)
        ida_funcs.reanalyze_function(
            chunk,
            BADADDR if start is None else start,
            BADADDR if end is None else end,
            analyze_parents,
        )
        return {"ea": address(chunk.start_ea), "queued": True}

    return write_call(ctx, mutate, "analysis.function_reanalyze")
