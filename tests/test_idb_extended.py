from __future__ import annotations

import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from idasrv.errors import INVALID_PARAMS, RpcError
from idasrv.registry import MethodRegistry


class ExtendedIDBTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = MethodRegistry()
        cls.registry.load()

    def setUp(self) -> None:
        self.bridge = Mock()
        self.ctx = SimpleNamespace(bridge=self.bridge)

    def call(self, method, **params):
        return self.registry.get("idb." + method).handler(self.ctx, params)

    def test_mutations_use_write_bridge(self) -> None:
        addr = {"ea": "0x1000"}
        names = {**addr, "name": "example"}
        methods = {
            "name_set": names,
            "name_force": names,
            "comment_set": addr,
            "comment_func_set": addr,
            "comment_extra_set": addr,
            "comment_extra_del": addr,
            "bytes_write": {**addr, "data_hex": "00ff"},
            "bytes_patch": {**addr, "data_hex": "00ff"},
            "bytes_revert": {**addr, "size": 2},
            "item_make_code": addr,
            "item_make_data": {**addr, "kind": "byte"},
            "item_make_string": {**addr, "size": 3},
            "item_undefine": addr,
            "entry_add": names,
            "entry_rename": {"ordinal": 1, "name": "example"},
            "entry_forwarder_set": {"ordinal": 1},
            "function_add": addr,
            "function_delete": addr,
            "function_rename": names,
            "function_bounds_set": {**addr, "end": "0x1010"},
            "function_flags": {**addr, "flags": 0},
            "function_frame": {**addr, "locals_size": 0},
            "function_type_apply": {**addr, "decl": "void test(void);"},
            "segment_add": {"start": 1, "end": 5, "name": "test"},
            "segment_delete": addr,
            "segment_update": {**addr, "perm": 0},
            "xref_add": {"from": 1, "to": 2},
            "xref_delete": {"from": 1, "to": 2},
        }
        for method, params in methods.items():
            with self.subTest(method=method):
                self.call(method, **params)
                self.assertIs(self.bridge.call.call_args.kwargs["write"], True)

    def test_read_variants_use_read_bridge(self) -> None:
        for method in ["function_flags", "function_frame", "function_chunks"]:
            with self.subTest(method=method):
                self.call(method, ea=0x1000)
                self.assertIs(self.bridge.call.call_args.kwargs["write"], False)

    def test_name_filter_runs_before_pagination(self) -> None:
        ida = SimpleNamespace(Names=lambda: [(1, "unrelated"), (2, "token"), (3, "TOKEN2")])
        self.bridge.call.side_effect = lambda action, **kwargs: action()
        with patch.dict(sys.modules, {"idautils": ida}):
            result = self.call("search_name", name_regex="ToKeN", offset=1, limit=1)
        self.assertEqual(result, {"total": 2, "count": 1, "offset": 1, "names": [{"ea": "0x3", "name": "TOKEN2"}]})

    def test_invalid_regex_reports_field_before_bridge(self) -> None:
        with self.assertRaises(RpcError) as raised:
            self.call("function_chunks", ea=1, address_regex="[")
        self.assertEqual(raised.exception.code, INVALID_PARAMS)
        self.assertEqual(raised.exception.data["field"], "address_regex")
        self.bridge.call.assert_not_called()

    def test_binary_search_paginates_forward_hits_with_zero_forward_flag(self) -> None:
        def find(pattern, start, *, range_end, flags):
            return next((ea for ea in [0x1000, 0x1010, 0x1011] if start <= ea < range_end), -1)

        ida = SimpleNamespace(BIN_SEARCH_FORWARD=0, BIN_SEARCH_BACKWARD=1, BIN_SEARCH_NOSHOW=2,
                              find_bytes=find)
        self.bridge.call.side_effect = lambda action, **kwargs: action()
        with patch.dict(sys.modules, {"ida_bytes": ida, "ida_ida": Mock()}):
            result = self.call("search_bytes", start=0x1000, end=0x1020, pattern="90",
                               address_regex="101", offset=1, limit=1)
        self.assertEqual(result["matches"], [{"ea": "0x1011"}])


if __name__ == "__main__":
    unittest.main()
