"""Serialization boundary between HTTP threads and the IDA main thread."""

from __future__ import annotations

import os
import queue
import threading
from typing import Any, Callable, TypeVar

import ida_kernwin
import ida_pro

from .errors import INTERNAL_ERROR, REQUEST_REJECTED, TIMEOUT, RpcError
from .log import debug
from .settings import active_settings

T = TypeVar("T")


class IDABridge:
    """Runs a callable through ``ida_kernwin.execute_sync``.

    A timeout is enforced with a small waiter thread.  This is important because
    ``execute_sync`` itself has no timeout and can wait indefinitely while IDA is
    showing a modal dialog.  If the timeout expires the queued callable may still
    run later; callers must treat timeout as "unknown outcome", not as rollback.
    """

    def __init__(self, default_timeout: float | None = None) -> None:
        if default_timeout is None:
            default_timeout = float(active_settings().bridge_timeout)
        self.default_timeout = max(0.1, float(default_timeout))
        self._pump_enabled = os.environ.get("IDASRV_BRIDGE_PUMP", "").lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        self._pump_queue: "queue.Queue[tuple[Callable[[], int], threading.Event]]" = queue.Queue()

    def pump(self, timeout: float = 0.05) -> bool:
        """Execute one queued callable on the calling thread.

        This is a test/embedding helper.  It is only used when
        ``IDASRV_BRIDGE_PUMP`` is enabled and there is no IDA event loop that
        would drain ``execute_sync`` requests.
        """
        try:
            thunk, done = self._pump_queue.get(timeout=max(0.0, float(timeout)))
        except queue.Empty:
            return False
        try:
            thunk()
        finally:
            done.set()
        return True

    def call(
        self,
        fn: Callable[[], T],
        *,
        write: bool = False,
        timeout: float | None = None,
        description: str = "IDA call",
    ) -> T:
        timeout_value = self.default_timeout if timeout is None else float(timeout)
        timeout_value = max(0.05, timeout_value)

        if ida_pro.is_main_thread():
            try:
                return fn()
            except RpcError:
                raise
            except Exception as exc:
                raise RpcError(
                    INTERNAL_ERROR,
                    "%s failed: %s" % (description, exc),
                    {"exception": type(exc).__name__, "message": str(exc)},
                ) from exc

        box: dict[str, Any] = {}
        done = threading.Event()

        def thunk() -> int:
            try:
                box["value"] = fn()
                box["ok"] = True
            except RpcError as exc:
                box["ok"] = False
                box["rpc_error"] = exc
            except BaseException as exc:  # noqa: BLE001 - reported to the RPC client
                box["ok"] = False
                box["error_type"] = type(exc).__name__
                box["error_message"] = str(exc)
            finally:
                done.set()
            return 0

        reqf = ida_kernwin.MFF_WRITE if write else ida_kernwin.MFF_READ
        if self._pump_enabled:
            self._pump_queue.put((thunk, done))
        else:
            thread = threading.Thread(
                target=self._execute,
                args=(thunk, reqf, description, box, done),
                name="idasrv-bridge",
                daemon=True,
            )
            thread.start()
        if not done.wait(timeout_value):
            raise RpcError(
                TIMEOUT,
                "IDA main thread did not complete %s in %.2fs" % (description, timeout_value),
                {"description": description, "timeout_seconds": timeout_value},
                http_status=503,
            )
        if box.get("rejected"):
            raise RpcError(
                REQUEST_REJECTED,
                "IDA rejected %s" % description,
                {
                    "description": description,
                    "exception": box.get("error_type"),
                    "message": box.get("error_message"),
                },
                http_status=409,
            )
        if isinstance(box.get("rpc_error"), RpcError):
            raise box["rpc_error"]
        if not box.get("ok"):
            exc_type = box.get("error_type", "Exception")
            exc_message = box.get("error_message", "unknown error")
            raise RpcError(
                INTERNAL_ERROR,
                "%s failed: %s" % (description, exc_message),
                {"exception": exc_type, "message": exc_message},
            )
        return box.get("value")

    @staticmethod
    def _execute(
        thunk: Callable[[], int],
        reqf: int,
        description: str,
        box: dict[str, Any],
        done: threading.Event,
    ) -> None:
        try:
            rc = ida_kernwin.execute_sync(thunk, reqf)
            if rc == -1:
                debug("execute_sync rejected %s" % description)
                if not done.is_set():
                    box["rejected"] = True
                    box["error_type"] = "RequestRejected"
                    box["error_message"] = "execute_sync returned -1"
                    done.set()
        except Exception as exc:  # pragma: no cover - depends on IDA runtime
            debug("execute_sync raised for %s: %r" % (description, exc))
            if not done.is_set():
                box["rejected"] = True
                box["error_type"] = type(exc).__name__
                box["error_message"] = str(exc)
                done.set()

