"""IDA plugin lifecycle wrapper for the local RPC service."""

from __future__ import annotations

import threading
import traceback
from typing import Any

import ida_idaapi
import ida_kernwin

from .context import AppContext
from .instance import InstanceInfo
from .log import log
from .settings import SettingsStore, active_store, set_active_store


PLUGIN_NAME = "idasrv"


class _DatabaseHooks(ida_kernwin.UI_Hooks):
    """Reconcile the service after IDA finishes changing databases."""

    def __init__(self, plugin: IdaSrvPlugin) -> None:
        super().__init__()
        self.plugin = plugin
        self._pending_context: AppContext | None = None
        self._closed = False

    def database_inited(self, is_new_database: int, idc_script: str | None) -> None:
        self._request_refresh()

    def database_closed(self) -> None:
        self._request_refresh(closed=True)

    def _request_refresh(self, *, closed: bool = False) -> None:
        current = self.plugin.ctx
        if current is None or not current.started:
            return
        pending = self._pending_context
        self._pending_context = current
        self._closed = closed or (pending is current and self._closed)
        if pending is not None:
            return

        def refresh() -> bool:
            previous = self._pending_context
            closed = self._closed
            self._pending_context = None
            self._closed = False
            if previous is not None and self.plugin._database_hooks is self:
                self.plugin._refresh_database_context(previous, closed=closed)
            return False

        if not ida_kernwin.execute_ui_requests([refresh]):
            self._pending_context = None
            self._closed = False
            log("could not schedule idasrv database refresh")


class IdaSrvPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_KEEP | ida_idaapi.PLUGIN_HIDE
    comment = "Loopback JSON-RPC bridge for IDAPython and the debugger"
    help = "Use the local idasrv HTTP API to control this IDA database."
    wanted_name = PLUGIN_NAME
    wanted_hotkey = ""

    def __init__(self) -> None:
        super().__init__()
        self.ctx: AppContext | None = None
        self.settings_store: SettingsStore = active_store()
        self.last_error: str | None = None
        self._lock = threading.RLock()
        self._database_hooks: _DatabaseHooks | None = None

    def init(self) -> int:
        try:
            set_active_store(self.settings_store)
        except Exception as exc:
            log("could not activate settings store: %s" % exc)

        try:
            self.start_service()
        except Exception as exc:
            log("plugin service start failed: %s" % exc)
            log(traceback.format_exc())
            try:
                ida_kernwin.msg("[idasrv] failed to start: %s\n" % exc)
            except Exception:
                pass

        hooks = _DatabaseHooks(self)
        if hooks.hook():
            self._database_hooks = hooks
        else:
            log("could not register idasrv database hooks")

        try:
            from .ui import register_settings_action

            register_settings_action(self)
        except Exception as exc:
            log("settings UI registration failed: %s" % exc)
            log(traceback.format_exc())
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg: int) -> None:
        try:
            from .ui import show_settings_dialog

            if show_settings_dialog(self):
                return
        except Exception as exc:
            log("could not show settings dialog: %s" % exc)
        ctx = self.ctx
        if ctx is None or not ctx.started:
            ida_kernwin.msg("[idasrv] service is not running\n")
            return
        ida_kernwin.msg(
            "[idasrv] http://%s:%d instance=%s\n"
            % (ctx.instance.host, ctx.instance.port, ctx.instance.instance_id)
        )

    def start_service(self, *, port: int | None = None) -> AppContext:
        with self._lock:
            current = self.ctx
            if current is not None and current.started:
                return current
            if current is not None:
                self._stop_context(current)
                self.ctx = None

            ctx: AppContext | None = None
            try:
                ctx = AppContext(settings=self.settings_store.get(), settings_store=self.settings_store)
                ctx.start(port=port)
            except Exception as exc:
                self.last_error = "%s: %s" % (type(exc).__name__, exc)
                if ctx is not None:
                    try:
                        ctx.stop()
                    except Exception as stop_exc:
                        log("cleanup after failed service start failed: %s" % stop_exc)
                raise
            self.ctx = ctx
            self.last_error = None
            return ctx

    def stop_service(self) -> None:
        with self._lock:
            ctx = self.ctx
            self.ctx = None
            self.last_error = None
            if ctx is not None:
                self._stop_context(ctx)

    def restart_service(self, *, port: int | None = None) -> AppContext:
        self.stop_service()
        return self.start_service(port=port)

    def _refresh_database_context(self, previous: AppContext, *, closed: bool) -> None:
        with self._lock:
            if self.ctx is not previous or not previous.started:
                return
            try:
                current = InstanceInfo.build(previous.bridge)
                old = previous.instance
                if not closed and (
                    current.dbctx_id, current.idb_path, current.input_path, current.root_filename
                ) == (
                    old.dbctx_id, old.idb_path, old.input_path, old.root_filename
                ):
                    return
                self.restart_service(port=old.port)
            except Exception as exc:
                self.last_error = str(exc)
                log("idasrv database refresh failed: %s" % exc)

    @staticmethod
    def _stop_context(ctx: AppContext) -> None:
        try:
            ctx.stop()
        except Exception as exc:
            log("plugin shutdown failed: %s" % exc)

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self.ctx is not None and self.ctx.started

    def status_snapshot(self) -> dict[str, Any]:
        with self._lock:
            ctx = self.ctx
            running = ctx is not None and ctx.started
            settings = self.settings_store.get()
            snapshot: dict[str, Any] = {
                "running": running,
                "settings": settings,
                "context_settings": ctx.settings if ctx is not None else None,
                "settings_path": str(self.settings_store.path),
                "last_error": self.last_error,
                "instance": None,
                "method_count": 0,
                "debugger": None,
            }
            if ctx is None:
                return snapshot
            snapshot["instance"] = ctx.instance.snapshot()
            snapshot["method_count"] = len(ctx.registry.list())

        if running:
            try:
                snapshot["debugger"] = ctx.dbg.status()
            except Exception as exc:
                snapshot["debugger"] = {
                    "loaded": False,
                    "name": None,
                    "process_state_name": "unavailable",
                    "error": str(exc),
                }
        return snapshot

    def term(self) -> None:
        hooks = self._database_hooks
        self._database_hooks = None
        if hooks is not None:
            hooks.unhook()
        try:
            from .ui import unregister_settings_action

            unregister_settings_action(self)
        except Exception as exc:
            log("settings UI cleanup failed: %s" % exc)
        self.stop_service()
