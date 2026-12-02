from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from idasrv.errors import INVALID_PARAMS, RpcError, invalid_params


class BridgeTests(unittest.TestCase):
    def test_execute_sync_preserves_rpc_error_and_write_flag(self) -> None:
        kernwin = SimpleNamespace(MFF_READ=1, MFF_WRITE=2, execute_sync=Mock(side_effect=lambda fn, mode: fn()))
        pro = SimpleNamespace(is_main_thread=lambda: False)
        path = Path(__file__).resolve().parents[1] / "idasrv" / "bridge.py"
        spec = importlib.util.spec_from_file_location("idasrv._bridge_for_test", path)
        module = importlib.util.module_from_spec(spec)

        def fail():
            raise invalid_params("invalid address range", "end")

        with patch.dict(sys.modules, {"ida_kernwin": kernwin, "ida_pro": pro}):
            spec.loader.exec_module(module)
            bridge = module.IDABridge(default_timeout=1)
            bridge._pump_enabled = False
            with self.assertRaises(RpcError) as raised:
                bridge.call(fail, write=True)

        self.assertEqual(raised.exception.code, INVALID_PARAMS)
        self.assertEqual(raised.exception.data["field"], "end")
        self.assertEqual(kernwin.execute_sync.call_args.args[1], kernwin.MFF_WRITE)
