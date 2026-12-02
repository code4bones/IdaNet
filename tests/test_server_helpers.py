from __future__ import annotations

import io
import json
import os
import unittest
from http.client import HTTPConnection
from types import SimpleNamespace
from unittest.mock import patch

from idasrv.errors import INVALID_PARAMS, INVALID_REQUEST, JOB_NOT_FOUND, TIMEOUT
from idasrv.server import RpcServer, _RpcHandler, _candidate_ports, response_http_status
from idasrv.settings import ServiceSettings


class ServerHelperTests(unittest.TestCase):
    def test_candidate_ports_explicit(self) -> None:
        with patch.dict(os.environ, {"IDASRV_PORT": "14000"}, clear=False):
            self.assertEqual(list(_candidate_ports()), [14000])

    def test_candidate_ports_range(self) -> None:
        env = {"IDASRV_PORT_BASE": "15000", "IDASRV_PORT_COUNT": "3"}
        with patch.dict(os.environ, env, clear=False):
            os.environ.pop("IDASRV_PORT", None)
            self.assertEqual(list(_candidate_ports()), [15000, 15001, 15002])

    def test_response_status_mapping(self) -> None:
        self.assertEqual(response_http_status({"result": 1}), 200)
        self.assertEqual(
            response_http_status({"error": {"code": INVALID_REQUEST}}),
            400,
        )
        self.assertEqual(
            response_http_status({"error": {"code": INVALID_PARAMS}}),
            400,
        )
        self.assertEqual(
            response_http_status({"error": {"code": JOB_NOT_FOUND}}),
            404,
        )
        self.assertEqual(response_http_status({"error": {"code": TIMEOUT}}), 503)

    def test_event_filter(self) -> None:
        event = {"type": "dbg.bpt", "job_id": "j1"}
        self.assertTrue(_RpcHandler._event_matches(event, {"dbg.bpt"}, None))
        self.assertFalse(_RpcHandler._event_matches(event, {"job"}, None))
        self.assertTrue(_RpcHandler._event_matches(event, set(), "j1"))
        self.assertFalse(_RpcHandler._event_matches(event, set(), "j2"))

    def test_chunk_framing(self) -> None:
        handler = object.__new__(_RpcHandler)
        handler.wfile = io.BytesIO()
        handler._write_chunk(b"abc")
        handler._write_chunk(b"")
        self.assertEqual(handler.wfile.getvalue(), b"3\r\nabc\r\n0\r\n\r\n")

    def test_dashboard_and_json_index_share_root(self) -> None:
        ctx = SimpleNamespace(instance=SimpleNamespace(instance_id="SampleApp"))
        server = RpcServer(ctx, ServiceSettings(port=0, ida_msg=False))
        server.start()
        connection = HTTPConnection(server.host, server.port, timeout=3)
        try:
            connection.request("GET", "/")
            page = connection.getresponse()
            self.assertEqual(page.status, 200)
            self.assertEqual(page.getheader("X-IDA-Instance"), "SampleApp")
            self.assertTrue(page.getheader("Content-Type").startswith("text/html"))
            self.assertIn("img-src 'self'", page.getheader("Content-Security-Policy"))
            body = page.read()
            self.assertIn(b"/dashboard.js", body)
            self.assertIn(b"/favicon.ico", body)

            for path, mime in [
                ("/dashboard.js", "text/javascript"),
                ("/dashboard.css", "text/css"),
                ("/favicon.ico", "image/vnd.microsoft.icon"),
            ]:
                with self.subTest(path=path):
                    connection.request("HEAD", path)
                    asset = connection.getresponse()
                    self.assertEqual(asset.status, 200)
                    self.assertTrue(asset.getheader("Content-Type").startswith(mime))
                    self.assertGreater(int(asset.getheader("Content-Length")), 0)
                    self.assertEqual(asset.read(), b"")

            connection.request("GET", "/", headers={"Accept": "application/json"})
            index = connection.getresponse()
            self.assertEqual(json.load(index)["endpoints"]["rpc"], "POST /rpc")
        finally:
            connection.close()
            server.stop()

    def test_listener_restart_closes_previous_context_keep_alive(self) -> None:
        old_context = SimpleNamespace(instance=SimpleNamespace(instance_id="ida"))
        old = RpcServer(old_context, ServiceSettings(port=0, ida_msg=False))
        old.start()
        connection = HTTPConnection(old.host, old.port, timeout=3)
        try:
            connection.request("GET", "/", headers={"Accept": "application/json"})
            response = connection.getresponse()
            self.assertEqual(json.load(response)["instance_id"], "ida")
            kept_alive = connection.sock
            self.assertIsNotNone(kept_alive)
            old.stop()
            self.assertEqual(kept_alive.recv(1), b"")

            new_context = SimpleNamespace(instance=SimpleNamespace(instance_id="SampleApp"))
            new = RpcServer(new_context, ServiceSettings(port=old.port, ida_msg=False))
            new.start()
            try:
                connection.close()
                connection.request("GET", "/", headers={"Accept": "application/json"})
                response = connection.getresponse()
                self.assertEqual(json.load(response)["instance_id"], "SampleApp")
            finally:
                new.stop()
        finally:
            connection.close()
            if not old.stopping.is_set():
                old.stop()


if __name__ == "__main__":
    unittest.main()
