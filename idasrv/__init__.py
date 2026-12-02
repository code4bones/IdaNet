"""Local IDA Pro 9.2 JSON-RPC bridge.

The package is intentionally small: HTTP/JSON-RPC is only a transport for
IDAPython calls.  There is no authentication or authorization layer; the
listener is loopback-only and every local client has the same privileges as the
IDA process that loaded the plugin.
"""

__version__ = "0.1.0"

