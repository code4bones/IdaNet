from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from idasrv.api.base import MethodSpec
from idasrv.errors import INTERNAL_ERROR, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, RpcError
from idasrv.events.bus import EventBus
from idasrv.jobs.manager import JobManager
from idasrv.jsonrpc import parse_json_payload, process_payload
from idasrv.registry import MethodRegistry


class FakeRegistry:
    def __init__(self) -> None:
        self.methods: dict[str, MethodSpec] = {}

    def add(self, name: str, handler, *, supports_defer: bool = False) -> None:
        self.methods[name] = MethodSpec(
            name=name,
            group="test",
            summary=name,
            handler=handler,
            supports_defer=supports_defer,
        )

    def get(self, name: str) -> MethodSpec:
        try:
            return self.methods[name]
        except KeyError:
            raise RpcError(METHOD_NOT_FOUND, "unknown method %s" % name)


def context() -> SimpleNamespace:
    registry = FakeRegistry()
    registry.add("test.echo", lambda ctx, params: params)
    registry.add("test.fail", lambda ctx, params: (_ for _ in ()).throw(RuntimeError("boom")))
    registry.add("test.rpc_error", lambda ctx, params: (_ for _ in ()).throw(RpcError(-32014, "no")))
    return SimpleNamespace(registry=registry)


class JsonRpcTests(unittest.TestCase):
    def test_debug_logs_request_and_response(self) -> None:
        with patch("idasrv.jsonrpc.debug_enabled", return_value=True), patch(
            "idasrv.jsonrpc.debug"
        ) as debug:
            response = process_payload(
                context(),
                {"jsonrpc": "2.0", "id": 7, "method": "test.echo", "params": {"x": 2}},
            )
        self.assertEqual(response["result"], {"x": 2})
        messages = [call.args[0] for call in debug.call_args_list]
        self.assertTrue(any("rpc <- id=7 method=test.echo" in item for item in messages))
        self.assertTrue(any("rpc -> id=7 method=test.echo ok" in item for item in messages))

    def test_debug_logs_rpc_errors(self) -> None:
        with patch("idasrv.jsonrpc.debug_enabled", return_value=True), patch(
            "idasrv.jsonrpc.debug"
        ) as debug:
            response = process_payload(
                context(),
                {"jsonrpc": "2.0", "id": 8, "method": "test.rpc_error"},
            )
        self.assertEqual(response["error"]["code"], -32014)
        messages = [call.args[0] for call in debug.call_args_list]
        self.assertTrue(any("rpc !! id=8 method=test.rpc_error code=-32014" in item for item in messages))

    def test_success(self) -> None:
        response = process_payload(
            context(),
            {"jsonrpc": "2.0", "id": 1, "method": "test.echo", "params": {"x": 2}},
        )
        self.assertEqual(response, {"jsonrpc": "2.0", "id": 1, "result": {"x": 2}})

    def test_notification_has_no_response(self) -> None:
        response = process_payload(
            context(),
            {"jsonrpc": "2.0", "method": "test.echo", "params": {"x": 2}},
        )
        self.assertIsNone(response)

    def test_scalar_is_invalid_request_not_notification(self) -> None:
        response = process_payload(context(), 7)
        self.assertEqual(response["error"]["code"], INVALID_REQUEST)
        self.assertIsNone(response["id"])

    def test_batch_with_scalar_returns_error(self) -> None:
        response = process_payload(context(), [1])
        self.assertEqual(len(response), 1)
        self.assertEqual(response[0]["error"]["code"], INVALID_REQUEST)

    def test_batch_mixed(self) -> None:
        response = process_payload(
            context(),
            [
                {"jsonrpc": "2.0", "id": "a", "method": "test.echo", "params": {"v": 1}},
                {"jsonrpc": "2.0", "method": "test.echo", "params": {"v": 2}},
                {"jsonrpc": "2.0", "id": "b", "method": "missing"},
            ],
        )
        self.assertEqual([item["id"] for item in response], ["a", "b"])
        self.assertEqual(response[0]["result"], {"v": 1})
        self.assertEqual(response[1]["error"]["code"], METHOD_NOT_FOUND)

    def test_empty_batch(self) -> None:
        response = process_payload(context(), [])
        self.assertEqual(response["error"]["code"], INVALID_REQUEST)

    def test_invalid_id(self) -> None:
        response = process_payload(
            context(),
            {"jsonrpc": "2.0", "id": True, "method": "test.echo"},
        )
        self.assertEqual(response["error"]["code"], INVALID_REQUEST)

    def test_wrong_version(self) -> None:
        response = process_payload(
            context(),
            {"jsonrpc": "1.0", "id": 1, "method": "test.echo"},
        )
        self.assertEqual(response["error"]["code"], INVALID_REQUEST)

    def test_params_must_be_object(self) -> None:
        response = process_payload(
            context(),
            {"jsonrpc": "2.0", "id": 1, "method": "test.echo", "params": [1]},
        )
        self.assertEqual(response["error"]["code"], -32602)

    def test_rpc_error_is_preserved(self) -> None:
        response = process_payload(
            context(),
            {"jsonrpc": "2.0", "id": 1, "method": "test.rpc_error"},
        )
        self.assertEqual(response["error"]["code"], -32014)

    def test_unhandled_exception_uses_internal_error(self) -> None:
        response = process_payload(
            context(),
            {"jsonrpc": "2.0", "id": 1, "method": "test.fail"},
        )
        self.assertEqual(response["error"]["code"], INTERNAL_ERROR)
        self.assertEqual(response["error"]["data"]["exception"], "RuntimeError")

    def test_notification_errors_are_suppressed(self) -> None:
        response = process_payload(
            context(),
            {"jsonrpc": "2.0", "method": "test.fail"},
        )
        self.assertIsNone(response)

    def test_parse_error(self) -> None:
        with self.assertRaises(RpcError) as raised:
            parse_json_payload(b"{")
        self.assertEqual(raised.exception.http_status, 400)

    def test_batch_defer_returns_tickets_and_preserves_sync_results(self) -> None:
        ctx = context()
        ctx.registry.add("test.read", lambda ctx, params: params, supports_defer=True)
        ctx.jobs = JobManager("test", EventBus("test"))
        self.addCleanup(ctx.jobs.stop)
        batch = [
            {"jsonrpc": "2.0", "id": index, "method": "test.read",
             "params": {"value": value, "defer": defer}}
            for index, value, defer in [(1, "strings", True), (2, "names", True), (3, "sync", False)]
        ]
        replies = process_payload(ctx, batch)
        self.assertEqual([reply["id"] for reply in replies], [1, 2, 3])
        first, second, synchronous = (reply["result"] for reply in replies)
        self.assertEqual(synchronous, {"value": "sync"})
        self.assertNotEqual(first["job_id"], second["job_id"])
        for ticket, expected in [(first, "strings"), (second, "names")]:
            self.assertEqual(ticket["state"], "queued")
            self.assertTrue(ticket["deferred"])
            self.assertFalse(ticket["result_available"])
            job_id = ticket["job_id"]
            snapshot = ctx.jobs.wait(job_id, timeout_ms=1000)
            self.assertTrue(snapshot["result_available"])
            self.assertIsNone(snapshot["result"])
            self.assertEqual(ctx.jobs.result(job_id), {"value": expected})

    def test_defer_rejects_control_writes_and_live_reads(self) -> None:
        registry = MethodRegistry()
        registry.load()
        ctx = SimpleNamespace(registry=registry)
        for method in (
            "dbg.start", "dbg.continue", "dbg.suspend", "dbg.exit", "dbg.regs", "system.status",
            "analysis.save", "idb.name_set", "idb.function_flags", "types.enum_options", "script.exec",
        ):
            with self.subTest(method=method):
                reply = process_payload(ctx, {
                    "jsonrpc": "2.0", "id": 1, "method": method, "params": {"defer": True},
                })
                self.assertEqual(reply["error"]["code"], INVALID_PARAMS)
                self.assertEqual(reply["error"]["data"], {"field": "defer"})

    def test_defer_requires_json_boolean(self) -> None:
        ctx = context()
        ctx.registry.add("test.read", lambda ctx, params: params, supports_defer=True)
        for value in (None, "true", 1):
            with self.subTest(value=value):
                reply = process_payload(ctx, {
                    "jsonrpc": "2.0", "id": 1, "method": "test.read", "params": {"defer": value},
                })
                self.assertEqual(reply["error"]["code"], INVALID_PARAMS)
                self.assertEqual(reply["error"]["data"], {"field": "defer"})

    def test_deferred_regex_error_keeps_field_in_jobs_result(self) -> None:
        registry = MethodRegistry()
        registry.load()
        ctx = SimpleNamespace(registry=registry, jobs=JobManager("test", EventBus("test")))
        self.addCleanup(ctx.jobs.stop)
        submitted = process_payload(ctx, {
            "jsonrpc": "2.0", "id": 1, "method": "idb.strings",
            "params": {"defer": True, "text_regex": "["},
        })
        job_id = submitted["result"]["job_id"]
        snapshot = ctx.jobs.wait(job_id, timeout_ms=1000)
        self.assertEqual(snapshot["state"], "failed")
        self.assertFalse(snapshot["result_available"])
        reply = process_payload(ctx, {
            "jsonrpc": "2.0", "id": 2, "method": "jobs.result", "params": {"job_id": job_id},
        })
        self.assertEqual(reply["error"], snapshot["error"])
        self.assertEqual(reply["error"]["data"], {"field": "text_regex"})


if __name__ == "__main__":
    unittest.main()
