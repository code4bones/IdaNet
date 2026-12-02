"""Execute a Python snippet inside the IDA process."""

from __future__ import annotations

import builtins
import contextlib
import io
import traceback
from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import get_bool, get_str, json_safe


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    code = get_str(params, "code", required=True)
    capture_stdout = get_bool(params, "capture_stdout", default=True)
    filename = get_str(params, "filename", default="<idasrv>")
    assert code is not None and filename is not None

    def run() -> dict[str, Any]:
        import idaapi
        import idc

        scope: dict[str, Any] = {
            "__name__": "__idasrv_script__",
            "__builtins__": builtins,
            "idaapi": idaapi,
            "idc": idc,
        }
        try:
            import idautils

            scope["idautils"] = idautils
        except Exception:
            pass
        stdout = io.StringIO()
        stderr = io.StringIO()
        result: dict[str, Any] = {
            "ok": True,
            "stdout": "",
            "stderr": "",
            "result": None,
        }
        compiled = compile(code, filename, "exec")
        try:
            if capture_stdout:
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    exec(compiled, scope, scope)
            else:
                exec(compiled, scope, scope)
        except BaseException as exc:
            result["ok"] = False
            result["exception"] = type(exc).__name__
            result["error"] = str(exc)
            result["traceback"] = traceback.format_exc()
        finally:
            if capture_stdout:
                result["stdout"] = stdout.getvalue()
                result["stderr"] = stderr.getvalue()
        if "result" in scope:
            result["result"] = json_safe(scope["result"])
        return result

    return ctx.bridge.call(run, write=True, timeout=60.0, description="script.exec")


METHOD = MethodSpec(
    name="script.exec",
    group="script",
    summary="Execute arbitrary Python in the IDA process. Local access is equivalent to full IDA control.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "code": {"type": "string"},
            "capture_stdout": {"type": "boolean", "default": True},
            "filename": {"type": "string", "default": "<idasrv>"},
        },
        "required": ["code"],
    },
    handler=handle,
)
