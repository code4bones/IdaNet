"""Headless end-to-end smoke test for the idasrv plugin.

Run this file with ``idat -A -S tools/idasrv_smoke.py <binary>``.  The script
drives HTTP from a worker thread and pumps IDA main-thread work from the script
thread, which makes it usable in batch mode without an interactive event loop.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import traceback
import urllib.request


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

os.environ.setdefault("IDASRV_BRIDGE_PUMP", "1")
os.environ.setdefault("IDASRV_IDA_MSG", "0")

from idasrv.context import AppContext  # noqa: E402


def rpc(base: str, method: str, params: dict, request_id: int = 1) -> dict:
    body = json.dumps(
        {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    request = urllib.request.Request(
        base + "/rpc",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if payload.get("error"):
        raise RuntimeError("%s: %s" % (method, payload["error"]))
    return payload.get("result")


def get_json(base: str, path: str) -> dict:
    with urllib.request.urlopen(base + path, timeout=15) as response:
        return json.loads(response.read().decode("utf-8"))


def inproc(ctx: AppContext, method: str, params: dict, request_id: int = 1) -> dict:
    from idasrv.jsonrpc import process_payload

    response = process_payload(
        ctx,
        {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params},
    )
    if response.get("error"):
        raise RuntimeError("%s: %s" % (method, response["error"]))
    return response.get("result")


def run_checks(call, results: dict[str, object]) -> None:
    results["status"] = call("system.status", {}, 1)
    results["methods"] = call("system.methods", {}, 2)
    results["dbg_status_before"] = call("dbg.status", {}, 3)
    results["dbg_load"] = call("dbg.load", {"name": "linux"}, 4)
    results["dbg_status_after"] = call("dbg.status", {}, 5)
    results["idb_info"] = call("idb.info", {}, 6)

    functions = call("idb.functions", {"offset": 0, "limit": 5}, 7)
    results["functions"] = functions
    rows = functions.get("functions", [])
    if not rows:
        raise RuntimeError("smoke binary has no functions")
    address = rows[0]["start"]
    results["disasm"] = call("idb.disasm", {"ea": address, "count": 3}, 8)
    results["xrefs"] = call("idb.xrefs", {"ea": address, "limit": 10}, 9)

    results["bpt_add"] = call("dbg.bpt_add", {"ea": address}, 10)
    results["bpt_list"] = call("dbg.bpt_list", {}, 11)
    results["bpt_del"] = call("dbg.bpt_del", {"ea": address}, 12)

    results["script"] = call(
        "script.exec",
        {"code": "result = 40 + 2\nprint('idasrv-smoke')"},
        13,
    )
    results["method_count"] = results["methods"]["count"]


def run_http_checks(base: str, results: dict[str, object]) -> None:
    results["healthz"] = get_json(base, "/healthz")
    results["http_methods"] = get_json(base, "/methods")
    run_checks(lambda method, params, rid: rpc(base, method, params, rid), results)


def main() -> None:
    output_path = os.environ.get("IDASRV_SMOKE_OUT", "/tmp/idasrv-smoke.json")
    report: dict[str, object] = {"ok": False, "started_at": time.time()}
    ctx: AppContext | None = None
    mode = "http"
    try:
        ctx = AppContext()
        result: dict[str, object] = {}
        failure: list[BaseException] = []

        try:
            ctx.start()
            base = "http://%s:%d" % (ctx.instance.host, ctx.instance.port)
        except OSError as exc:
            report["transport_ok"] = False
            report["transport_error"] = "%s: %s" % (type(exc).__name__, exc)
            mode = "inproc"
            ctx.stop()
            ctx = AppContext()
            ctx.registry.load()
            ctx.dbg.install_hooks()
        else:
            report["transport_ok"] = True

        report["mode"] = mode
        report["instance"] = ctx.instance.snapshot()

        if mode == "http":
            def run() -> None:
                run_http_checks(base, result)
        else:
            def run() -> None:
                run_checks(lambda method, params, rid: inproc(ctx, method, params, rid), result)

        def worker() -> None:
            try:
                run()
            except BaseException as exc:
                failure.append(exc)

        thread = threading.Thread(target=worker, name="idasrv-smoke-client", daemon=True)
        thread.start()
        deadline = time.monotonic() + 90.0
        while thread.is_alive() and time.monotonic() < deadline:
            ctx.bridge.pump(0.01)
        thread.join(timeout=1.0)
        if thread.is_alive():
            raise TimeoutError("smoke client did not finish")
        if failure:
            raise failure[0]
        report["checks"] = result
        report["ok"] = bool(result.get("status", {}).get("instance_id"))
    except BaseException as exc:
        report["error"] = "%s: %s" % (type(exc).__name__, exc)
        report["traceback"] = traceback.format_exc()
    finally:
        if ctx is not None:
            try:
                ctx.stop()
            except BaseException as exc:
                report.setdefault("cleanup_error", repr(exc))
        report["finished_at"] = time.time()
        with open(output_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2, default=str)
        print(json.dumps({"ok": report.get("ok"), "output": output_path}))


if __name__ == "__main__":
    main()
