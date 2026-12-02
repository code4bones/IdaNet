from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from idasrv.errors import INVALID_PARAMS, RpcError
from idasrv.registry import MethodRegistry


class AnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = MethodRegistry()
        cls.registry.load()

    def setUp(self) -> None:
        self.bridge = Mock()
        self.ctx = SimpleNamespace(bridge=self.bridge)

    def call(self, method, **params):
        return self.registry.get("analysis." + method).handler(self.ctx, params)

    def test_mutations_use_write_bridge(self) -> None:
        bounds = {"start": 1, "end": 2}
        methods = {
            "save": {},
            "reload": {"path": "input.bin", "is_remote": False},
            "flush": {},
            "undo": {},
            "redo": {},
            "undo_point": {},
            "auto_wait": {},
            "auto_wait_range": bounds,
            "plan_and_wait": bounds,
            "db_flag_set": {"flag": 2, "enabled": False},
            "function_reanalyze": {"ea": 1},
        }
        for method, params in methods.items():
            with self.subTest(method=method):
                self.call(method, **params)
                self.assertIs(self.bridge.call.call_args.kwargs["write"], True)

    def test_reload_requires_path_and_remote_mode_before_bridge(self) -> None:
        for params, field in [({"is_remote": False}, "path"), ({"path": "a.bin"}, "is_remote")]:
            with self.subTest(field=field):
                with self.assertRaises(RpcError) as raised:
                    self.call("reload", **params)
                self.assertEqual(raised.exception.code, INVALID_PARAMS)
                self.assertEqual(raised.exception.data["field"], field)
        self.bridge.call.assert_not_called()

    def test_save_passes_unsigned_default_flags_to_ida(self) -> None:
        loader = Mock(PATH_TYPE_IDB=1)
        loader.get_path.return_value = "current.i64"
        self.bridge.call.side_effect = lambda action, **kwargs: action()
        with patch.dict("sys.modules", {"ida_loader": loader}):
            self.assertEqual(self.call("save")["path"], "current.i64")
            loader.save_database.assert_called_with(None, 0xFFFFFFFF)
            self.assertEqual(self.call("save", path="copy.i64", flags=0)["path"], "copy.i64")
            loader.save_database.assert_called_with("copy.i64", 0)

    def test_wait_range_reports_cancellation(self) -> None:
        self.bridge.call.side_effect = lambda action, **kwargs: action()
        ida = SimpleNamespace(auto_wait_range=lambda start, end: -1)
        with patch.dict("sys.modules", {"ida_auto": ida}):
            result = self.call("auto_wait_range", start=1, end=2)
        self.assertEqual(result, {"start": "0x1", "end": "0x2", "steps": -1, "ok": False})

    def test_undo_point_passes_label_as_undo_description(self) -> None:
        undo = Mock()
        self.bridge.call.side_effect = lambda action, **kwargs: action()
        with patch.dict("sys.modules", {"ida_undo": undo}):
            self.call("undo_point", label="Before editing")
        undo.create_undo_point.assert_called_once_with("IdaNet", "Before editing")
