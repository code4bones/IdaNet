"""Application context shared by plugin, HTTP server and method handlers."""

from __future__ import annotations

import threading
import time
from dataclasses import replace
from typing import Any

from .bridge import IDABridge
from .debugger import DebuggerController
from .events import EventBus
from .instance import InstanceInfo, InstanceRegistry
from .jobs.manager import JobManager
from .log import log
from .registry import MethodRegistry
from .settings import ServiceSettings, SettingsStore, active_store


class AppContext:
    def __init__(
        self,
        settings: ServiceSettings | None = None,
        settings_store: SettingsStore | None = None,
    ) -> None:
        self.settings_store = settings_store if settings_store is not None else active_store()
        self.settings = settings if settings is not None else self.settings_store.get()
        self.bridge = IDABridge(default_timeout=self.settings.bridge_timeout)
        self.instance = InstanceInfo.build(self.bridge)
        self.registry_store = InstanceRegistry()
        self.events = EventBus(self.instance.instance_id)
        self.jobs = JobManager(self.instance.instance_id, self.events)
        self.dbg = DebuggerController(
            self.bridge,
            self.events,
            self.instance.instance_id,
        )
        self.registry = MethodRegistry()
        self.server: Any = None
        self._lock = threading.RLock()
        self._started = False
        self._stopped = False
        self.stopping_event = threading.Event()

    def start(self, *, port: int | None = None) -> None:
        with self._lock:
            if self._started:
                return
            self.registry.load()
            self.dbg.install_hooks()
            self.jobs.start()
            from .server import RpcServer

            settings = self.settings if port is None else replace(self.settings, port=port)
            self.server = RpcServer(self, settings)
            self.instance.port = self.server.port
            self.instance.host = self.server.host
            self.server.start()
            self.registry_store.publish(self.instance)
            self._started = True
            log(
                "RPC server listening on http://%s:%d (%s)"
                % (self.instance.host, self.instance.port, self.instance.instance_id)
            )

    @property
    def started(self) -> bool:
        return self._started and not self._stopped

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
            self.stopping_event.set()
        log("stopping RPC server")
        if self.server is not None:
            try:
                self.server.stop()
            except Exception as exc:
                log("server stop failed: %s" % exc)
        try:
            self.jobs.stop()
        except Exception as exc:
            log("jobs stop failed: %s" % exc)
        try:
            self.events.close()
        except Exception:
            pass
        try:
            self.dbg.uninstall_hooks()
        except Exception as exc:
            log("debugger hooks stop failed: %s" % exc)
        try:
            self.registry_store.unpublish(self.instance)
        except Exception as exc:
            log("discovery cleanup failed: %s" % exc)

    def schedule_shutdown(self) -> None:
        def worker() -> None:
            time.sleep(0.1)
            self.stop()

        threading.Thread(target=worker, name="idasrv-shutdown", daemon=True).start()

