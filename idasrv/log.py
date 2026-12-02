"""Small logging helper that works both under IDA and in tests."""

from __future__ import annotations

import sys
import threading
import time

from .settings import ServiceSettings, active_settings

_lock = threading.Lock()


def _runtime_settings() -> ServiceSettings:
    try:
        return active_settings()
    except Exception:
        return ServiceSettings()


def log(message: str, *, ida_msg: bool | None = None) -> None:
    stamp = time.strftime("%H:%M:%S")
    line = "[idasrv %s] %s" % (stamp, message)
    settings = _runtime_settings()
    if ida_msg is None:
        ida_msg = settings.ida_msg
    with _lock:
        try:
            print(line, file=sys.stderr, flush=True)
        except Exception:
            pass
        if ida_msg:
            try:
                import ida_kernwin

                ida_kernwin.msg(line + "\n")
            except Exception:
                pass


def debug(message: str) -> None:
    if not debug_enabled():
        return
    # Debug mode is an explicit request to observe RPC traffic. Mirror it to
    # the Output window even when general log mirroring is disabled.
    log(message, ida_msg=True)


def debug_enabled() -> bool:
    return bool(_runtime_settings().debug)

