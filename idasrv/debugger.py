"""Debugger state, hook correlation and low-level read helpers."""

from __future__ import annotations

import sys
import threading
import time
from typing import Any, Callable, Iterable

import ida_dbg
import ida_idd

from .errors import (
    DEBUGGER_BUSY,
    DEBUGGER_NOT_LOADED,
    PROCESS_NOT_SUSPENDED,
    REQUEST_REJECTED,
    TIMEOUT,
    JobCancelled,
    RpcError,
)
from .log import debug
from .util import address, b64encode, json_safe, serializable_int


STOP_EVENTS = frozenset(
    {
        "bpt",
        "exception",
        "step_into",
        "step_over",
        "step_until_ret",
        "run_to",
        "suspend",
        "process_exit",
    }
)

PUBLIC_EVENT_NAMES = {
    "process_start": "dbg.process_start",
    "process_exit": "dbg.process_exit",
    "process_attach": "dbg.process_attach",
    "process_detach": "dbg.process_detach",
    "thread_start": "dbg.thread_start",
    "thread_exit": "dbg.thread_exit",
    "library_load": "dbg.library_load",
    "library_unload": "dbg.library_unload",
    "information": "dbg.information",
    "suspend": "dbg.suspended",
    "bpt": "dbg.bpt",
    "exception": "dbg.exception",
    "step_into": "dbg.step_into",
    "step_over": "dbg.step_over",
    "step_until_ret": "dbg.step_until_ret",
    "run_to": "dbg.run_to",
    "trace": "dbg.trace",
    "request_error": "dbg.request_error",
    "bpt_changed": "dbg.bpt_changed",
}

_SEGPERM_EXEC = 1
_SEGPERM_WRITE = 2
_SEGPERM_READ = 4


def _memory_info_row(row: Any) -> dict[str, Any]:
    return {
        "start": address(row.start_ea),
        "end": address(row.end_ea),
        "name": row.name,
        "class": row.sclass,
        "base": address(row.sbase),
        "bitness": int(row.bitness),
        "perm": int(row.perm),
    }


def _memory_info_rows(info: Any) -> list[dict[str, Any]]:
    return [_memory_info_row(info.at(index)) for index in range(len(info))]


def _memory_tuple_rows(rows: Iterable[Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for row in rows:
        start, end, name, sclass, sbase, bitness, perm = row
        result.append(
            {
                "start": address(start),
                "end": address(end),
                "name": name,
                "class": sclass,
                "base": address(sbase),
                "bitness": int(bitness),
                "perm": int(perm),
            }
        )
    return result


def _database_bitness() -> int:
    try:
        import ida_ida

        bits = int(ida_ida.inf_get_abibits())
    except Exception:
        return 2
    if bits >= 64:
        return 2
    if bits >= 32:
        return 1
    return 0


def _proc_maps_rows(tid: int) -> list[dict[str, Any]]:
    """Read a local Linux debuggee's map when IDA has no snapshot to serve."""
    if not sys.platform.startswith("linux") or tid <= 0:
        return []
    try:
        with open("/proc/%d/maps" % tid, "r", encoding="utf-8", errors="replace") as stream:
            lines = stream.readlines()
    except OSError:
        return []
    bitness = _database_bitness()
    rows: list[dict[str, Any]] = []
    for line in lines:
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        try:
            start_text, end_text = parts[0].split("-", 1)
            start_ea = int(start_text, 16)
            end_ea = int(end_text, 16)
        except ValueError:
            continue
        perms = parts[1]
        perm = 0
        if "r" in perms:
            perm |= _SEGPERM_READ
        if "w" in perms:
            perm |= _SEGPERM_WRITE
        if "x" in perms:
            perm |= _SEGPERM_EXEC
        rows.append(
            {
                "start": address(start_ea),
                "end": address(end_ea),
                "name": parts[5].strip() if len(parts) > 5 else "",
                "class": "",
                "base": address(0),
                "bitness": bitness,
                "perm": perm,
            }
        )
    return rows


def _post_request(request: Callable[..., Any], *args: Any) -> Any:
    """Post a debugger request and let IDA execute its request queue.

    The ``request_*`` functions only enqueue a command.  When the bridge runs
    them through ``execute_sync`` nothing pumps the queue afterwards, so
    continue/step/start/attach would stay pending forever.
    """
    result = request(*args)
    if result:
        ida_dbg.run_requests()
    return result


class _Waiter:
    def __init__(self, expected: set[str]) -> None:
        self.expected = expected
        self.done = False
        self.payload: dict[str, Any] | None = None
        self.error: RpcError | None = None


class DebuggerController:
    def __init__(self, bridge: Any, events: Any, instance_id: str) -> None:
        self.bridge = bridge
        self.events = events
        self.instance_id = instance_id
        self._cv = threading.Condition(threading.RLock())
        self._lane = threading.Lock()
        self._waiter: _Waiter | None = None
        self._last_event: dict[str, Any] | None = None
        self._event_seq = 0
        self._hooks: Any = None
        self._meminfo_cache: Any = None
        self._meminfo_dirty = False

    # ---------------------------------------------------------------- hooks
    def install_hooks(self) -> None:
        if self._hooks is not None:
            return
        self._hooks = _DebugHooks(self)
        if not self._hooks.hook():
            self._hooks = None
            raise RpcError(REQUEST_REJECTED, "could not install debugger hooks")
        try:
            self.bridge.call(
                self._configure_options_main,
                write=True,
                timeout=5.0,
                description="configure debugger options",
            )
        except RpcError as exc:
            debug("could not disable exception dialogs: %s" % exc)

    def uninstall_hooks(self) -> None:
        hooks = self._hooks
        self._hooks = None
        if hooks is not None:
            try:
                hooks.unhook()
            except Exception as exc:
                debug("unhook failed: %r" % exc)

    def on_event(self, kind: str, data: dict[str, Any] | None = None) -> None:
        payload_data = json_safe(data or {})
        if kind in ("process_start", "process_exit", "process_attach", "process_detach"):
            self._meminfo_dirty = True
        public_name = PUBLIC_EVENT_NAMES.get(kind, "dbg." + kind)
        event = self.events.publish(public_name, payload_data)
        with self._cv:
            self._event_seq += 1
            payload = {
                "seq": self._event_seq,
                "time": time.time(),
                "type": kind,
                "event": public_name,
                "data": payload_data,
            }
            self._last_event = payload
            waiter = self._waiter
            if waiter is not None and not waiter.done and (
                "*" in waiter.expected or kind in waiter.expected
            ):
                waiter.payload = payload
                waiter.done = True
                self._cv.notify_all()

    def on_request_error(self, failed_command: int, failed_notification: int) -> None:
        data = {
            "failed_command": int(failed_command),
            "failed_dbg_notification": int(failed_notification),
        }
        self.events.publish("dbg.request_error", data)
        error = RpcError(
            REQUEST_REJECTED,
            "IDA rejected debugger request",
            data,
        )
        with self._cv:
            self._event_seq += 1
            self._last_event = {
                "seq": self._event_seq,
                "time": time.time(),
                "type": "request_error",
                "event": "dbg.request_error",
                "data": data,
            }
            waiter = self._waiter
            if waiter is not None and not waiter.done:
                waiter.error = error
                waiter.done = True
                self._cv.notify_all()

    def last_event(self) -> dict[str, Any] | None:
        with self._cv:
            return None if self._last_event is None else dict(self._last_event)

    def _set_progress(self, job: Any, message: str) -> None:
        if job is not None:
            with self._cv:
                job.set_progress(message)
            self.events.publish("job", job.snapshot(), job_id=job.job_id)

    # ------------------------------------------------------------ primitives
    def run_request(
        self,
        name: str,
        expected: Iterable[str],
        request: Callable[[], Any],
        *,
        validate: Callable[[Any], tuple[bool, str]] | None = None,
        timeout_ms: int = 30000,
        cancel_event: threading.Event | None = None,
        job: Any = None,
        write: bool = True,
    ) -> dict[str, Any]:
        if cancel_event is None and job is not None:
            cancel_event = getattr(job, "cancel_event", None)
        if not self._lane.acquire(blocking=False):
            raise RpcError(
                DEBUGGER_BUSY,
                "another debugger command is active",
                {"command": name},
                http_status=409,
            )
        waiter = _Waiter(set(expected))
        with self._cv:
            self._waiter = waiter
        deadline = time.monotonic() + max(1, int(timeout_ms)) / 1000.0
        try:
            self._set_progress(job, "posting %s" % name)
            result = self.bridge.call(
                lambda: _post_request(request),
                write=write,
                timeout=max(1.0, int(timeout_ms) / 1000.0 + 1.0),
                description=name,
            )
            if validate is not None:
                ok, message = validate(result)
            else:
                ok, message = bool(result), "%s was rejected" % name
            if not ok:
                raise RpcError(
                    REQUEST_REJECTED,
                    message,
                    {"command": name, "result": json_safe(result)},
                )
            self._set_progress(job, "waiting for debugger event")
            return self._await(waiter, deadline, cancel_event)
        finally:
            with self._cv:
                if self._waiter is waiter:
                    self._waiter = None
                self._cv.notify_all()
            self._lane.release()

    def wait_for_event(
        self,
        expected: Iterable[str],
        *,
        timeout_ms: int = 30000,
        cancel_event: threading.Event | None = None,
        job: Any = None,
    ) -> dict[str, Any]:
        if cancel_event is None and job is not None:
            cancel_event = getattr(job, "cancel_event", None)
        if not self._lane.acquire(blocking=False):
            raise RpcError(
                DEBUGGER_BUSY,
                "another debugger command is active",
                {"command": "dbg.wait"},
                http_status=409,
            )
        waiter = _Waiter(set(expected))
        with self._cv:
            self._waiter = waiter
        deadline = time.monotonic() + max(1, int(timeout_ms)) / 1000.0
        try:
            self._set_progress(job, "waiting for debugger event")
            return self._await(waiter, deadline, cancel_event)
        finally:
            with self._cv:
                if self._waiter is waiter:
                    self._waiter = None
                self._cv.notify_all()
            self._lane.release()

    def _await(
        self,
        waiter: _Waiter,
        deadline: float,
        cancel_event: threading.Event | None,
    ) -> dict[str, Any]:
        while True:
            with self._cv:
                if waiter.done:
                    if waiter.error is not None:
                        raise waiter.error
                    assert waiter.payload is not None
                    return waiter.payload
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RpcError(
                        TIMEOUT,
                        "timed out waiting for debugger event; the process may still be running",
                        {"expected_events": sorted(waiter.expected)},
                        http_status=503,
                    )
                self._cv.wait(min(remaining, 0.25))
            if cancel_event is not None and cancel_event.is_set():
                raise JobCancelled()

    # ------------------------------------------------------------- queries
    def status(self) -> dict[str, Any]:
        data = self.bridge.call(self._status_main, write=False, timeout=5.0, description="dbg.status")
        data["last_event"] = self.last_event()
        return data

    def _status_main(self) -> dict[str, Any]:
        def safe(fn: Callable[[], Any], default: Any = None) -> Any:
            try:
                return fn()
            except Exception:
                return default

        loaded = bool(safe(ida_dbg.dbg_is_loaded, False))
        state = int(safe(ida_dbg.get_process_state, int(ida_dbg.DSTATE_NOTASK)))
        state_name = {
            int(ida_dbg.DSTATE_NOTASK): "notask",
            int(ida_dbg.DSTATE_SUSP): "suspended",
            int(ida_dbg.DSTATE_RUN): "running",
        }.get(state, "unknown")
        tid = safe(ida_dbg.get_current_thread, None)
        ip = None
        if state == int(ida_dbg.DSTATE_SUSP):
            ip = safe(ida_dbg.get_ip_val, None)
        return {
            "loaded": loaded,
            "name": safe(ida_idd.dbg_get_name, None) if loaded else None,
            "process_state": state,
            "process_state_name": state_name,
            "busy": bool(safe(ida_dbg.is_debugger_busy, False)),
            "can_query": bool(safe(ida_dbg.dbg_can_query, False)),
            "current_tid": tid,
            "ip": address(ip),
        }

    def input_path(self) -> str:
        return self.bridge.call(
            _input_path_main,
            write=False,
            timeout=5.0,
            description="input path",
        )

    def ensure_loaded(self) -> None:
        loaded = self.bridge.call(ida_dbg.dbg_is_loaded, write=False, timeout=5.0, description="dbg_is_loaded")
        if not loaded:
            raise RpcError(DEBUGGER_NOT_LOADED, "no debugger loaded", http_status=409)

    def load(self, name: str, remote: bool = False) -> dict[str, Any]:
        ok = self.bridge.call(
            lambda: ida_dbg.load_debugger(name, bool(remote)),
            write=True,
            timeout=30.0,
            description="load debugger %s" % name,
        )
        if not ok:
            raise RpcError(REQUEST_REJECTED, "could not load debugger %s" % name)
        return {"loaded": True, "name": name, "remote": bool(remote)}

    def processes(self) -> dict[str, Any]:
        self.ensure_loaded()

        def collect() -> dict[str, Any]:
            items = ida_idd.procinfo_vec_t()
            result = ida_dbg.get_processes(items)
            rows = []
            if result >= 0:
                for item in items:
                    rows.append({"pid": int(item.pid), "name": item.name})
            return {"count": len(rows), "processes": rows, "result": int(result)}

        return self.bridge.call(collect, write=False, timeout=15.0, description="dbg.processes")

    def modules(self) -> dict[str, Any]:
        self.ensure_loaded()

        def collect() -> dict[str, Any]:
            rows = []
            module = ida_idd.modinfo_t()
            ok = bool(ida_dbg.get_first_module(module))
            while ok:
                rows.append(
                    {
                        "name": module.name,
                        "base": address(module.base),
                        "size": int(module.size),
                        "rebase_to": address(module.rebase_to),
                    }
                )
                ok = bool(ida_dbg.get_next_module(module))
            return {"count": len(rows), "modules": rows}

        return self.bridge.call(collect, write=False, timeout=15.0, description="dbg.modules")

    def threads(self) -> dict[str, Any]:
        self.ensure_loaded()

        def collect() -> dict[str, Any]:
            qty = int(ida_dbg.get_thread_qty())
            current = ida_dbg.get_current_thread()
            rows = []
            for index in range(qty):
                tid = ida_dbg.getn_thread(index)
                rows.append(
                    {
                        "tid": int(tid),
                        "name": ida_dbg.getn_thread_name(index),
                        "current": int(tid) == int(current),
                    }
                )
            return {"count": qty, "current_tid": int(current), "threads": rows}

        return self.bridge.call(collect, write=False, timeout=10.0, description="dbg.threads")

    def regs(self, tid: int | None = None) -> dict[str, Any]:
        self.ensure_suspended()

        def collect() -> dict[str, Any]:
            actual_tid = int(tid) if tid is not None else int(ida_dbg.get_current_thread())
            values = ida_dbg.get_reg_vals(actual_tid, -1)
            table = ida_idd.dbg_get_registers() or []
            rows = []
            for index, regval in enumerate(values):
                info = table[index] if index < len(table) else None
                if info is None:
                    name = "reg%d" % index
                    dtype = None
                    flags = 0
                    cls = 0
                else:
                    name, flags, cls, dtype, bit_strings, default_mask = info
                try:
                    value = regval.pyval(dtype) if dtype is not None else None
                except Exception:
                    value = None
                item: dict[str, Any] = {
                    "index": index,
                    "name": name,
                    "flags": int(flags),
                    "class": int(cls),
                }
                if isinstance(value, bool):
                    item.update({"type": "bool", "value": bool(value)})
                elif isinstance(value, int):
                    item.update(
                        {
                            "type": "int",
                            "value": serializable_int(value),
                            "value_hex": "0x%x" % value,
                        }
                    )
                elif isinstance(value, float):
                    item.update({"type": "float", "value": value})
                elif isinstance(value, (bytes, bytearray)):
                    item.update({"type": "bytes", "encoding": "base64", "value": b64encode(bytes(value))})
                else:
                    item.update({"type": type(value).__name__, "value": json_safe(value)})
                rows.append(item)
            return {"tid": actual_tid, "count": len(rows), "registers": rows}

        return self.bridge.call(collect, write=False, timeout=10.0, description="dbg.regs")

    def set_register(self, name: str, value: Any, tid: int | None = None) -> dict[str, Any]:
        self.ensure_suspended()

        def apply() -> dict[str, Any]:
            if tid is None:
                ok = ida_dbg.set_reg_val(name, value)
            else:
                table = ida_idd.dbg_get_registers() or []
                index = next((i for i, item in enumerate(table) if item[0] == name), None)
                if index is None:
                    raise RpcError(REQUEST_REJECTED, "unknown register %s" % name, {"name": name})
                ok = ida_dbg.set_reg_val(int(tid), index, value)
            if not ok:
                raise RpcError(REQUEST_REJECTED, "could not set register %s" % name, {"name": name})
            return {"name": name, "ok": True}

        return self.bridge.call(apply, write=True, timeout=10.0, description="dbg.reg_set")

    def stack(self, tid: int | None = None) -> dict[str, Any]:
        self.ensure_suspended()

        def collect() -> dict[str, Any]:
            actual_tid = int(tid) if tid is not None else int(ida_dbg.get_current_thread())
            trace = ida_idd.call_stack_t()
            ok = bool(ida_dbg.collect_stack_trace(actual_tid, trace))
            frames = []
            for frame in trace:
                frames.append(
                    {
                        "callea": address(frame.callea),
                        "funcea": address(frame.funcea),
                        "fp": address(frame.fp),
                        "funcok": bool(frame.funcok),
                    }
                )
            return {"tid": actual_tid, "ok": ok, "count": len(frames), "frames": frames}

        return self.bridge.call(collect, write=False, timeout=15.0, description="dbg.stack")

    def ensure_suspended(self) -> None:
        self.ensure_loaded()

        def check() -> int:
            return int(ida_dbg.get_process_state())

        state = self.bridge.call(check, write=False, timeout=5.0, description="process state")
        if state != int(ida_dbg.DSTATE_SUSP):
            raise RpcError(
                PROCESS_NOT_SUSPENDED,
                "process must be suspended",
                {"process_state": state},
                http_status=409,
            )

    # --------------------------------------------------------------- memory
    def read_memory(self, ea: int, size: int) -> dict[str, Any]:
        self.ensure_suspended()
        if size <= 0 or size > 16 * 1024 * 1024:
            raise RpcError(REQUEST_REJECTED, "size must be in range 1..16777216")

        def read() -> bytes | None:
            return ida_idd.dbg_read_memory(ea, size)

        data = self.bridge.call(read, write=False, timeout=20.0, description="dbg.mem_read")
        if data is None:
            raise RpcError(REQUEST_REJECTED, "could not read debuggee memory", {"ea": address(ea)})
        return {
            "ea": address(ea),
            "requested_size": size,
            "size": len(data),
            "encoding": "base64",
            "data": b64encode(bytes(data)),
        }

    def write_memory(self, ea: int, data: bytes) -> dict[str, Any]:
        self.ensure_suspended()
        if not data or len(data) > 16 * 1024 * 1024:
            raise RpcError(REQUEST_REJECTED, "data must contain 1..16777216 bytes")

        def write() -> bool:
            return bool(ida_idd.dbg_write_memory(ea, data))

        ok = self.bridge.call(write, write=True, timeout=20.0, description="dbg.mem_write")
        if not ok:
            raise RpcError(REQUEST_REJECTED, "could not write debuggee memory", {"ea": address(ea)})
        return {"ea": address(ea), "size": len(data), "ok": True}

    def memory_map(self) -> dict[str, Any]:
        def collect() -> dict[str, Any]:
            if not ida_dbg.dbg_is_loaded():
                raise RpcError(DEBUGGER_NOT_LOADED, "no debugger loaded", http_status=409)

            if self._meminfo_cache is None or self._meminfo_dirty:
                self._meminfo_cache = ida_idd.meminfo_vec_t()
                self._meminfo_dirty = False

            ranges: list[dict[str, Any]] = []
            source = "none"

            # DRC_NOCHG (-6) means "the map did not change", in which case IDA
            # leaves the supplied vector untouched.  Keep one vector per
            # controller and reuse it instead of allocating an empty one.
            try:
                ida_dbg.get_dbg_memory_info(self._meminfo_cache)
            except Exception as exc:
                debug("get_dbg_memory_info failed: %r" % exc)
            else:
                if len(self._meminfo_cache):
                    ranges = _memory_info_rows(self._meminfo_cache)
                    source = "ida_dbg"

            if not ranges:
                try:
                    cached = ida_idd.dbg_get_memory_info() or []
                except Exception as exc:
                    debug("dbg_get_memory_info failed: %r" % exc)
                    cached = []
                if cached:
                    ranges = _memory_tuple_rows(cached)
                    source = "ida_idd"

            if not ranges:
                try:
                    tid = int(ida_dbg.get_current_thread())
                except Exception:
                    tid = 0
                ranges = _proc_maps_rows(tid)
                if ranges:
                    source = "procfs"

            return {"count": len(ranges), "ranges": ranges, "source": source}

        return self.bridge.call(collect, write=True, timeout=20.0, description="dbg.mem_map")

    # ---------------------------------------------------------- breakpoints
    def bpt_list(self) -> dict[str, Any]:
        self.ensure_loaded()

        def collect() -> dict[str, Any]:
            rows = []
            for index in range(int(ida_dbg.get_bpt_qty())):
                bpt = ida_dbg.bpt_t()
                if not ida_dbg.getn_bpt(index, bpt):
                    continue
                rows.append(_bpt_snapshot(index, bpt))
            return {"count": len(rows), "breakpoints": rows}

        return self.bridge.call(collect, write=False, timeout=10.0, description="dbg.bpt_list")

    def bpt_add(self, ea: int, size: int = 0, bpt_type: int | None = None) -> dict[str, Any]:
        self.ensure_loaded()

        def add() -> bool:
            if bpt_type is None:
                return bool(ida_dbg.add_bpt(ea, size))
            return bool(ida_dbg.add_bpt(ea, size, bpt_type))

        ok = self.bridge.call(add, write=True, timeout=10.0, description="dbg.bpt_add")
        if not ok:
            raise RpcError(REQUEST_REJECTED, "could not add breakpoint", {"ea": address(ea)})
        return {"ea": address(ea), "size": size, "ok": True}

    def bpt_del(self, ea: int) -> dict[str, Any]:
        self.ensure_loaded()
        ok = self.bridge.call(
            lambda: bool(ida_dbg.del_bpt(ea)),
            write=True,
            timeout=10.0,
            description="dbg.bpt_del",
        )
        if not ok:
            raise RpcError(REQUEST_REJECTED, "could not delete breakpoint", {"ea": address(ea)})
        return {"ea": address(ea), "ok": True}

    def bpt_enable(self, ea: int) -> dict[str, Any]:
        self.ensure_loaded()
        ok = self.bridge.call(
            lambda: bool(ida_dbg.enable_bpt(ea)),
            write=True,
            timeout=10.0,
            description="dbg.bpt_enable",
        )
        if not ok:
            raise RpcError(REQUEST_REJECTED, "could not enable breakpoint", {"ea": address(ea)})
        return {"ea": address(ea), "ok": True}

    def bpt_disable(self, ea: int) -> dict[str, Any]:
        self.ensure_loaded()
        ok = self.bridge.call(
            lambda: bool(ida_dbg.disable_bpt(ea)),
            write=True,
            timeout=10.0,
            description="dbg.bpt_disable",
        )
        if not ok:
            raise RpcError(REQUEST_REJECTED, "could not disable breakpoint", {"ea": address(ea)})
        return {"ea": address(ea), "ok": True}

    def bpt_condition(self, ea: int, condition: str | None) -> dict[str, Any]:
        self.ensure_loaded()

        def update() -> dict[str, Any]:
            bpt = ida_dbg.bpt_t()
            if not ida_dbg.get_bpt(ea, bpt):
                raise RpcError(REQUEST_REJECTED, "breakpoint not found", {"ea": address(ea)})
            try:
                bpt.condition = condition
            except Exception as exc:
                raise RpcError(
                    REQUEST_REJECTED,
                    "could not set breakpoint condition: %s" % exc,
                ) from exc
            if not ida_dbg.update_bpt(bpt):
                raise RpcError(REQUEST_REJECTED, "could not update breakpoint", {"ea": address(ea)})
            return {"ea": address(ea), "condition": condition, "ok": True}

        return self.bridge.call(update, write=True, timeout=10.0, description="dbg.bpt_cond")

    # ------------------------------------------------------------- commands
    def select_thread(self, tid: int) -> dict[str, Any]:
        self.ensure_suspended()
        ok = self.bridge.call(
            lambda: bool(ida_dbg.select_thread(tid)),
            write=True,
            timeout=10.0,
            description="dbg.select_thread",
        )
        if not ok:
            raise RpcError(REQUEST_REJECTED, "could not select thread", {"tid": tid})
        return {"tid": tid, "ok": True}

    def suspend_thread(self, tid: int) -> dict[str, Any]:
        self.ensure_suspended()
        result = self.bridge.call(
            lambda: int(ida_dbg.suspend_thread(tid)),
            write=True,
            timeout=10.0,
            description="dbg.suspend_thread",
        )
        if result != 1:
            raise RpcError(REQUEST_REJECTED, "could not suspend thread", {"tid": tid, "result": result})
        return {"tid": tid, "ok": True}

    def resume_thread(self, tid: int) -> dict[str, Any]:
        self.ensure_suspended()
        result = self.bridge.call(
            lambda: int(ida_dbg.resume_thread(tid)),
            write=True,
            timeout=10.0,
            description="dbg.resume_thread",
        )
        if result != 1:
            raise RpcError(REQUEST_REJECTED, "could not resume thread", {"tid": tid, "result": result})
        return {"tid": tid, "ok": True}

    def request_suspend(self) -> bool:
        self.ensure_loaded()
        return bool(
            self.bridge.call(
                lambda: _post_request(ida_dbg.request_suspend_process),
                write=True,
                timeout=10.0,
                description="request_suspend_process",
            )
        )

    def _configure_options_main(self) -> dict[str, int]:
        old = int(ida_dbg.set_debugger_options(int(ida_dbg.EXCDLG_NEVER)))
        new = old & ~int(ida_dbg.DOPT_EXCDLG)
        ida_dbg.set_debugger_options(new)
        return {"old": old, "new": new}

    def process_state(self) -> int:
        return int(
            self.bridge.call(
                ida_dbg.get_process_state,
                write=False,
                timeout=5.0,
                description="process state",
            )
        )

    def _ensure_debugger(self, name: str, remote: bool) -> dict[str, Any]:
        loaded = bool(
            self.bridge.call(
                ida_dbg.dbg_is_loaded,
                write=False,
                timeout=5.0,
                description="dbg_is_loaded",
            )
        )
        if loaded:
            current = self.bridge.call(
                ida_idd.dbg_get_name,
                write=False,
                timeout=5.0,
                description="dbg_get_name",
            )
            return {"loaded": True, "already_loaded": True, "name": current}
        return self.load(name, remote)

    def _require_no_process(self, command: str) -> None:
        state = self.process_state()
        if state != int(ida_dbg.DSTATE_NOTASK):
            raise RpcError(
                REQUEST_REJECTED,
                "%s requires that no process is being debugged" % command,
                {"process_state": state},
            )

    def _synthetic_event(self, kind: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        self.on_event(kind, data or {})
        event = self.last_event()
        assert event is not None
        return event

    def job_start(
        self,
        *,
        path: str | None,
        args: str | None,
        sdir: str | None,
        debugger: str,
        remote: bool,
        timeout_ms: int,
        job: Any = None,
    ) -> dict[str, Any]:
        self._require_no_process("dbg.start")
        self._ensure_debugger(debugger, remote)
        resolved = path or self.input_path()
        if not resolved:
            raise RpcError(
                REQUEST_REJECTED,
                "no executable path supplied and the database has no input file",
            )
        return self.run_request(
            "dbg.start",
            {"process_start"},
            lambda: ida_dbg.request_start_process(resolved, args, sdir),
            validate=lambda result: (
                int(result) > 0,
                "start request was rejected (result=%s)" % result,
            ),
            timeout_ms=timeout_ms,
            job=job,
        )

    def job_attach(
        self,
        *,
        pid: int,
        event_id: int,
        debugger: str,
        remote: bool,
        timeout_ms: int,
        job: Any = None,
    ) -> dict[str, Any]:
        self._require_no_process("dbg.attach")
        self._ensure_debugger(debugger, remote)
        return self.run_request(
            "dbg.attach",
            {"process_attach"},
            lambda: ida_dbg.request_attach_process(int(pid), int(event_id)),
            validate=lambda result: (
                int(result) > 0,
                "attach request was rejected (result=%s)" % result,
            ),
            timeout_ms=timeout_ms,
            job=job,
        )

    def job_detach(self, *, timeout_ms: int, job: Any = None) -> dict[str, Any]:
        self.ensure_loaded()
        if self.process_state() == int(ida_dbg.DSTATE_NOTASK):
            raise RpcError(REQUEST_REJECTED, "no process is being debugged")
        return self.run_request(
            "dbg.detach",
            {"process_detach", "process_exit"},
            ida_dbg.request_detach_process,
            timeout_ms=timeout_ms,
            job=job,
        )

    def job_exit(self, *, timeout_ms: int, job: Any = None) -> dict[str, Any]:
        self.ensure_loaded()
        if self.process_state() == int(ida_dbg.DSTATE_NOTASK):
            return self._synthetic_event("process_exit", {"already_exited": True})
        return self.run_request(
            "dbg.exit",
            {"process_exit", "process_detach"},
            ida_dbg.request_exit_process,
            timeout_ms=timeout_ms,
            job=job,
        )

    def job_suspend(self, *, timeout_ms: int, job: Any = None) -> dict[str, Any]:
        self.ensure_loaded()
        state = self.process_state()
        if state == int(ida_dbg.DSTATE_NOTASK):
            raise RpcError(REQUEST_REJECTED, "no process is being debugged")
        if state == int(ida_dbg.DSTATE_SUSP):
            return self._synthetic_event("suspend", {"already_suspended": True})
        return self.run_request(
            "dbg.suspend",
            {"suspend", "process_exit"},
            ida_dbg.request_suspend_process,
            timeout_ms=timeout_ms,
            job=job,
        )

    def job_continue(self, *, timeout_ms: int, job: Any = None) -> dict[str, Any]:
        self.ensure_suspended()
        return self.run_request(
            "dbg.continue",
            STOP_EVENTS,
            ida_dbg.request_continue_process,
            timeout_ms=timeout_ms,
            job=job,
        )

    def job_step_into(self, *, timeout_ms: int, job: Any = None) -> dict[str, Any]:
        self.ensure_suspended()
        return self.run_request(
            "dbg.step_into",
            {"step_into", "bpt", "exception", "suspend", "process_exit"},
            ida_dbg.request_step_into,
            timeout_ms=timeout_ms,
            job=job,
        )

    def job_step_over(self, *, timeout_ms: int, job: Any = None) -> dict[str, Any]:
        self.ensure_suspended()
        return self.run_request(
            "dbg.step_over",
            {"step_over", "bpt", "exception", "suspend", "process_exit"},
            ida_dbg.request_step_over,
            timeout_ms=timeout_ms,
            job=job,
        )

    def job_step_until_ret(self, *, timeout_ms: int, job: Any = None) -> dict[str, Any]:
        self.ensure_suspended()
        return self.run_request(
            "dbg.step_until_ret",
            {"step_until_ret", "bpt", "exception", "suspend", "process_exit"},
            ida_dbg.request_step_until_ret,
            timeout_ms=timeout_ms,
            job=job,
        )

    def job_run_to(self, *, ea: int, timeout_ms: int, job: Any = None) -> dict[str, Any]:
        self.ensure_suspended()
        return self.run_request(
            "dbg.run_to",
            {"run_to", "bpt", "exception", "suspend", "process_exit"},
            lambda: ida_dbg.request_run_to(ea),
            timeout_ms=timeout_ms,
            job=job,
        )

    def job_wait(
        self,
        *,
        events: Iterable[str],
        timeout_ms: int,
        job: Any = None,
    ) -> dict[str, Any]:
        return self.wait_for_event(
            events,
            timeout_ms=timeout_ms,
            job=job,
        )


def _bpt_snapshot(index: int, bpt: ida_dbg.bpt_t) -> dict[str, Any]:
    condition = None
    try:
        condition = bpt.condition
    except Exception:
        pass
    return {
        "index": index,
        "ea": address(bpt.ea),
        "size": int(bpt.size),
        "type": int(bpt.type),
        "enabled": bool(bpt.enabled()),
        "hardware": bool(bpt.is_hwbpt()),
        "pass_count": int(bpt.pass_count),
        "flags": int(bpt.flags),
        "condition": json_safe(condition),
    }


def _input_path_main() -> str:
    import ida_nalt

    try:
        return ida_nalt.get_input_file_path() or ""
    except Exception:
        return ""


class _DebugHooks(ida_dbg.DBG_Hooks):
    def __init__(self, controller: DebuggerController) -> None:
        super().__init__()
        self.controller = controller

    def dbg_process_start(self, pid, tid, ea, name, base, size):
        self.controller.on_event(
            "process_start",
            {
                "pid": int(pid),
                "tid": int(tid),
                "ea": address(ea),
                "name": name,
                "base": address(base),
                "size": int(size),
            },
        )

    def dbg_process_exit(self, pid, tid, ea, exit_code):
        self.controller.on_event(
            "process_exit",
            {"pid": int(pid), "tid": int(tid), "ea": address(ea), "exit_code": int(exit_code)},
        )

    def dbg_process_attach(self, pid, tid, ea, name, base, size):
        self.controller.on_event(
            "process_attach",
            {
                "pid": int(pid),
                "tid": int(tid),
                "ea": address(ea),
                "name": name,
                "base": address(base),
                "size": int(size),
            },
        )

    def dbg_process_detach(self, pid, tid, ea):
        self.controller.on_event(
            "process_detach",
            {"pid": int(pid), "tid": int(tid), "ea": address(ea)},
        )

    def dbg_thread_start(self, pid, tid, ea):
        self.controller.on_event(
            "thread_start", {"pid": int(pid), "tid": int(tid), "ea": address(ea)}
        )

    def dbg_thread_exit(self, pid, tid, ea, exit_code):
        self.controller.on_event(
            "thread_exit",
            {"pid": int(pid), "tid": int(tid), "ea": address(ea), "exit_code": int(exit_code)},
        )

    def dbg_library_load(self, pid, tid, ea, name, base, size):
        self.controller.on_event(
            "library_load",
            {
                "pid": int(pid),
                "tid": int(tid),
                "ea": address(ea),
                "name": name,
                "base": address(base),
                "size": int(size),
            },
        )

    def dbg_library_unload(self, pid, tid, ea, info):
        self.controller.on_event(
            "library_unload",
            {"pid": int(pid), "tid": int(tid), "ea": address(ea), "info": info},
        )

    def dbg_information(self, pid, tid, ea, info):
        self.controller.on_event(
            "information",
            {"pid": int(pid), "tid": int(tid), "ea": address(ea), "info": info},
        )

    def dbg_exception(self, pid, tid, ea, exc_code, exc_can_cont, exc_ea, exc_info):
        self.controller.on_event(
            "exception",
            {
                "pid": int(pid),
                "tid": int(tid),
                "ea": address(ea),
                "code": int(exc_code),
                "can_continue": bool(exc_can_cont),
                "exc_ea": address(exc_ea),
                "info": exc_info,
            },
        )
        return 0

    def dbg_suspend_process(self):
        self.controller.on_event("suspend", {})

    def dbg_bpt(self, tid, bptea):
        self.controller.on_event("bpt", {"tid": int(tid), "ea": address(bptea)})
        return 0

    def dbg_trace(self, tid, ip):
        self.controller.on_event("trace", {"tid": int(tid), "ip": address(ip)})
        return 1

    def dbg_request_error(self, failed_command, failed_dbg_notification):
        self.controller.on_request_error(failed_command, failed_dbg_notification)

    def dbg_step_into(self):
        self.controller.on_event("step_into", {})

    def dbg_step_over(self):
        self.controller.on_event("step_over", {})

    def dbg_run_to(self, pid, tid, ea):
        self.controller.on_event(
            "run_to", {"pid": int(pid), "tid": int(tid), "ea": address(ea)}
        )

    def dbg_step_until_ret(self):
        self.controller.on_event("step_until_ret", {})

    def dbg_bpt_changed(self, bptev_code, bpt):
        self.controller.on_event(
            "bpt_changed",
            {"event_code": int(bptev_code), "ea": address(bpt.ea)},
        )

