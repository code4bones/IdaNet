"""Loopback HTTP server for JSON-RPC 2.0 and Server-Sent Events."""

from __future__ import annotations

import json
import queue
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable

from .errors import (
    DEBUGGER_BUSY,
    DEBUGGER_NOT_LOADED,
    INSTANCE_MISMATCH,
    INVALID_PARAMS,
    INVALID_REQUEST,
    JOB_CANCELLED,
    JOB_NOT_FINISHED,
    JOB_NOT_FOUND,
    PARSE_ERROR,
    PROCESS_NOT_SUSPENDED,
    REQUEST_REJECTED,
    SHUTTING_DOWN,
    TIMEOUT,
    RpcError,
)
from .events.bus import sse_event
from .jsonrpc import parse_json_payload, process_payload
from .log import debug, log
from .settings import ServiceSettings, active_settings


_DASHBOARD_DIR = Path(__file__).with_name("dashboard")
_DASHBOARD_ASSETS = {
    "/": ("index.html", "text/html"),
    "/dashboard.css": ("dashboard.css", "text/css"),
    "/dashboard.js": ("dashboard.js", "text/javascript"),
    "/favicon.ico": ("favicon.ico", "image/vnd.microsoft.icon"),
}


def _candidate_ports(settings: ServiceSettings | None = None) -> Iterable[int]:
    if settings is None:
        settings = ServiceSettings.from_environment()
    return settings.candidate_ports()


def _iter_errors(payload: Any) -> Iterable[dict[str, Any]]:
    if isinstance(payload, list):
        for item in payload:
            if isinstance(item, dict) and isinstance(item.get("error"), dict):
                yield item
        return
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        yield payload


def response_http_status(payload: Any) -> int:
    codes = set()
    for item in _iter_errors(payload):
        try:
            codes.add(int(item["error"]["code"]))
        except Exception:
            continue
    if not codes:
        return 200
    if codes & {PARSE_ERROR, INVALID_REQUEST, INVALID_PARAMS}:
        return 400
    if INSTANCE_MISMATCH in codes or SHUTTING_DOWN in codes:
        return 409
    if TIMEOUT in codes:
        return 503
    if JOB_NOT_FOUND in codes:
        return 404
    if codes & {
        JOB_NOT_FINISHED,
        JOB_CANCELLED,
        DEBUGGER_BUSY,
        DEBUGGER_NOT_LOADED,
        PROCESS_NOT_SUSPENDED,
    }:
        return 409
    if REQUEST_REJECTED in codes:
        return 200
    return 200


class _ThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler]) -> None:
        self._connections: set[socket.socket] = set()
        self._connections_lock = threading.Lock()
        super().__init__(address, handler)

    def get_request(self) -> tuple[socket.socket, tuple[str, int]]:
        connection, address = super().get_request()
        with self._connections_lock:
            self._connections.add(connection)
        return connection, address

    def shutdown_request(self, connection: socket.socket) -> None:
        try:
            super().shutdown_request(connection)
        finally:
            with self._connections_lock:
                self._connections.discard(connection)

    def server_close(self) -> None:
        super().server_close()
        # server_close closes the listener. Handler threads may still be waiting
        # on keep-alive sockets from the previous IDA context.
        with self._connections_lock:
            connections = tuple(self._connections)
        for connection in connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class RpcServer:
    def __init__(self, ctx: Any, settings: ServiceSettings | None = None) -> None:
        self.ctx = ctx
        self.settings = settings if settings is not None else active_settings()
        self.host = "127.0.0.1"
        self.max_body = int(self.settings.max_body)
        self.sse_keepalive = max(1.0, float(self.settings.sse_keepalive))
        self._stopping = threading.Event()
        self._httpd: _ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        last_error: OSError | None = None
        for port in _candidate_ports(self.settings):
            try:
                httpd = _ThreadingHTTPServer((self.host, int(port)), _RpcHandler)
            except OSError as exc:
                last_error = exc
                debug("idasrv: port %s is not available: %s" % (port, exc))
                continue
            httpd.ctx = ctx  # type: ignore[attr-defined]
            httpd.max_body = self.max_body  # type: ignore[attr-defined]
            httpd.sse_keepalive = self.sse_keepalive  # type: ignore[attr-defined]
            httpd.stopping = self._stopping  # type: ignore[attr-defined]
            self._httpd = httpd
            break
        if self._httpd is None:
            raise OSError("could not bind idasrv listener: %s" % last_error)
        self.port = int(self._httpd.server_address[1])

    def start(self) -> None:
        if self._thread is not None:
            return
        assert self._httpd is not None
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.2},
            name="idasrv-http",
            daemon=True,
        )
        self._thread.start()
        log("idasrv: listening on http://%s:%d" % (self.host, self.port))

    def stop(self) -> None:
        self._stopping.set()
        httpd = self._httpd
        if httpd is None:
            return
        try:
            httpd.shutdown()
        except Exception as exc:
            debug("idasrv: http shutdown failed: %r" % exc)
        try:
            httpd.server_close()
        except Exception as exc:
            debug("idasrv: http close failed: %r" % exc)
        thread = self._thread
        if (
            thread is not None
            and thread.is_alive()
            and thread is not threading.current_thread()
        ):
            thread.join(timeout=2.0)

    @property
    def stopping(self) -> threading.Event:
        return self._stopping


class _RpcHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "idasrv/0.1"
    sys_version = ""

    @property
    def ctx(self) -> Any:
        return self.server.ctx  # type: ignore[attr-defined]

    @property
    def instance_id(self) -> str:
        try:
            return str(self.ctx.instance.instance_id)
        except Exception:
            return ""

    def log_message(self, fmt: str, *args: Any) -> None:
        debug("idasrv http: %s - %s" % (self.address_string(), fmt % args))

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._base_headers(0)
        self.send_header("Allow", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-IDA-Instance")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()

    def do_GET(self) -> None:
        try:
            self._handle_get()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            debug("idasrv: GET failed: %r" % exc)
            self._safe_error(exc)

    def do_POST(self) -> None:
        try:
            self._handle_post()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            debug("idasrv: POST failed: %r" % exc)
            self._safe_error(exc)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_PUT(self) -> None:
        self._method_not_allowed()

    def do_DELETE(self) -> None:
        self._method_not_allowed()

    def do_PATCH(self) -> None:
        self._method_not_allowed()

    def _method_not_allowed(self) -> None:
        self._send_json(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": INVALID_REQUEST,
                    "message": "method not allowed",
                },
            },
            status=405,
        )

    def _handle_get(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        error = self._instance_error()
        if error is not None:
            self._send_rpc_error(error)
            return
        if path == "/healthz":
            snapshot = dict(self.ctx.instance.snapshot())
            snapshot["ok"] = True
            snapshot["methods"] = len(self.ctx.registry.list())
            snapshot["server"] = {"host": self.ctx.instance.host, "port": self.ctx.instance.port}
            snapshot["uptime_seconds"] = max(0.0, time.time() - snapshot.get("started_at", time.time()))
            self._send_json(snapshot)
            return
        if path == "/methods":
            methods = self.ctx.registry.list()
            groups: dict[str, list[dict[str, Any]]] = {}
            for item in methods:
                groups.setdefault(str(item.get("group", "other")), []).append(item)
            self._send_json(
                {
                    "instance_id": self.instance_id,
                    "count": len(methods),
                    "groups": groups,
                    "methods": methods,
                }
            )
            return
        if path == "/events":
            self._serve_events(urllib.parse.parse_qs(parsed.query))
            return
        if path in _DASHBOARD_ASSETS and (path != "/" or not self._wants_json()):
            filename, content_type = _DASHBOARD_ASSETS[path]
            self._send_dashboard_asset(filename, content_type)
            return
        if path == "/":
            self._send_json(
                {
                    "instance_id": self.instance_id,
                    "endpoints": {
                        "healthz": "/healthz",
                        "methods": "/methods",
                        "rpc": "POST /rpc",
                        "events": "/events",
                    },
                }
            )
            return
        self._send_json(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": INVALID_REQUEST, "message": "not found"},
            },
            status=404,
        )

    def _handle_post(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        error = self._instance_error()
        if error is not None:
            self._send_rpc_error(error)
            return
        if path != "/rpc":
            self._send_json(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": INVALID_REQUEST, "message": "not found"},
                },
                status=404,
            )
            return
        try:
            raw = self._read_body()
            payload = parse_json_payload(raw)
            result = process_payload(self.ctx, payload)
        except RpcError as exc:
            self._send_rpc_error(exc, status=exc.http_status)
            return
        if result is None:
            self.send_response(204)
            self._base_headers(0)
            self.end_headers()
            return
        self._send_json(result, status=response_http_status(result))

    def _read_body(self) -> bytes:
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            raise RpcError(
                INVALID_REQUEST,
                "chunked request bodies are not supported",
                http_status=411,
            )
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            raise RpcError(
                INVALID_REQUEST,
                "Content-Length is required",
                http_status=411,
            )
        try:
            length = int(raw_length)
        except (TypeError, ValueError):
            raise RpcError(INVALID_REQUEST, "invalid Content-Length", http_status=400)
        if length <= 0:
            raise RpcError(INVALID_REQUEST, "request body is empty", http_status=400)
        limit = int(getattr(self.server, "max_body", 32 * 1024 * 1024))
        if length > limit:
            raise RpcError(
                INVALID_REQUEST,
                "request body is too large",
                {"limit": limit, "content_length": length},
                http_status=413,
            )
        data = self.rfile.read(length)
        if len(data) != length:
            raise RpcError(
                INVALID_REQUEST,
                "request body ended prematurely",
                {"expected": length, "read": len(data)},
                http_status=400,
            )
        return data

    def _instance_error(self) -> RpcError | None:
        requested = self.headers.get("X-IDA-Instance")
        if requested and requested != self.instance_id:
            return RpcError(
                INSTANCE_MISMATCH,
                "instance mismatch",
                {"requested": requested, "actual": self.instance_id},
                http_status=409,
            )
        return None

    def _base_headers(self, content_length: int) -> None:
        self.send_header("X-IDA-Instance", self.instance_id)
        self.send_header("Cache-Control", "no-store")
        if content_length:
            self.send_header("Content-Length", str(content_length))

    def _wants_json(self) -> bool:
        accept = self.headers.get("Accept", "")
        types = {part.split(";", 1)[0].strip().lower() for part in accept.split(",")}
        return "application/json" in types and "text/html" not in types

    def _send_dashboard_asset(self, filename: str, content_type: str) -> None:
        body = (_DASHBOARD_DIR / filename).read_bytes()
        self.send_response(200)
        charset = "; charset=utf-8" if content_type.startswith("text/") else ""
        self.send_header("Content-Type", content_type + charset)
        self.send_header("X-Content-Type-Options", "nosniff")
        if content_type == "text/html":
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
                "base-uri 'none'; frame-ancestors 'none'",
            )
        self._base_headers(len(body))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self._base_headers(len(body))
        if status >= 400:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
            self.wfile.flush()

    def _send_rpc_error(self, error: RpcError, *, status: int | None = None) -> None:
        self._send_json(
            {"jsonrpc": "2.0", "id": None, "error": error.as_dict()},
            status=error.http_status if status is None else status,
        )

    def _safe_error(self, exc: BaseException) -> None:
        try:
            self._send_json(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32603,
                        "message": "internal server error",
                        "data": {"exception": type(exc).__name__, "message": str(exc)},
                    },
                },
                status=500,
            )
        except Exception:
            pass

    def _serve_events(self, query: dict[str, list[str]]) -> None:
        filters: set[str] = set()
        for raw in list(query.get("events", [])) + list(query.get("type", [])):
            for item in raw.split(","):
                item = item.strip()
                if item:
                    filters.add(item)
        job_values = query.get("job_id", [])
        job_filter = job_values[0] if job_values else None
        subscription = self.ctx.events.subscribe()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache, no-transform")
            self.send_header("Connection", "keep-alive")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("X-IDA-Instance", self.instance_id)
            self.end_headers()
            hello = {
                "seq": 0,
                "time": time.time(),
                "type": "hello",
                "instance_id": self.instance_id,
                "data": {"instance_id": self.instance_id, "filters": sorted(filters)},
            }
            self._write_chunk(sse_event(hello))
            keepalive = float(getattr(self.server, "sse_keepalive", 15.0))
            stopping = getattr(self.server, "stopping", None)
            while stopping is None or not stopping.is_set():
                try:
                    event = subscription.queue.get(timeout=keepalive)
                except queue.Empty:
                    self._write_chunk(b": keepalive\n\n")
                    continue
                if event.get("type") == "__closed__":
                    break
                if not self._event_matches(event, filters, job_filter):
                    continue
                self._write_chunk(sse_event(event))
        finally:
            self.ctx.events.unsubscribe(subscription)
            try:
                self._write_chunk(b"")
            except Exception:
                pass
            self.close_connection = True

    @staticmethod
    def _event_matches(
        event: dict[str, Any],
        filters: set[str],
        job_filter: str | None,
    ) -> bool:
        if job_filter is not None:
            event_job = event.get("job_id")
            if event_job is None and isinstance(event.get("data"), dict):
                event_job = event["data"].get("job_id")
            if event_job != job_filter:
                return False
        if not filters:
            return True
        names = {str(event.get("type", "")), str(event.get("event", ""))}
        return bool(names & filters)

    def _write_chunk(self, data: bytes) -> None:
        if data:
            self.wfile.write(("%x\r\n" % len(data)).encode("ascii"))
            self.wfile.write(data)
            self.wfile.write(b"\r\n")
        else:
            self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        try:
            default = self.responses.get(code, ("error",))[0]
            self._send_json(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": INVALID_REQUEST,
                        "message": message or default,
                    },
                },
                status=code,
            )
        except Exception:
            try:
                super().send_error(code, message, explain)
            except Exception:
                pass
