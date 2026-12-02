from __future__ import annotations

import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from idasrv.errors import INVALID_PARAMS, RpcError
from idasrv.registry import MethodRegistry


class TypesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = MethodRegistry()
        cls.registry.load()

    def setUp(self) -> None:
        self.bridge = Mock()
        self.ctx = SimpleNamespace(bridge=self.bridge)

    def call(self, method, **params):
        return self.registry.get("types." + method).handler(self.ctx, params)

    def test_mutations_use_write_bridge(self) -> None:
        named = {"name": "Example"}
        member = {**named, "member": "field"}
        decl = {"decl": "int"}
        arg = {"ea": 0x1000, "index": 0}
        methods = {
            "declare": decl,
            "apply": {"ea": 1, **decl},
            "delete": named,
            "typedef": {"decl": "typedef int Alias;"},
            "member_add": {**member, **decl},
            "member_update": {**member, "new_name": "updated"},
            "member_delete": member,
            "enum_create": named,
            "enum_member_add": {**member, "value": 1},
            "enum_member_update": {**member, "value": 0},
            "enum_member_delete": member,
            "enum_options": {**named, "bitmask": False},
            "prototype_set": {"ea": 1, "decl": "void example(void);"},
            "arg_add": {**arg, **named, **decl},
            "arg_update": {**arg, "comment": ""},
            "arg_delete": arg,
            "til_add": named,
            "til_delete": named,
            "til_store": named,
            "set_at": {"ea": 1, **named},
        }
        for method, params in methods.items():
            with self.subTest(method=method):
                self.call(method, **params)
                self.assertIs(self.bridge.call.call_args.kwargs["write"], True)

    def test_enum_options_read_uses_read_bridge(self) -> None:
        self.call("enum_options", name="Example")
        self.assertIs(self.bridge.call.call_args.kwargs["write"], False)

    def test_library_filter_runs_before_pagination(self) -> None:
        base1 = SimpleNamespace(name="one", desc="Common definitions", nbases=0)
        base2 = SimpleNamespace(name="two", desc="Common prototypes", nbases=0)
        root = SimpleNamespace(
            name="local", desc="Local types", nbases=2, base=[base1, base2].__getitem__,
        )
        self.bridge.call.side_effect = lambda action, **kwargs: action()
        with patch.dict(sys.modules, {"ida_typeinf": SimpleNamespace(get_idati=lambda: root)}):
            result = self.call("til_list", description_regex="COMMON", offset=1, limit=1)
        self.assertEqual((result["total"], result["count"], result["offset"]), (2, 1, 1))
        self.assertEqual(result["libraries"][0]["name"], "two")

    def test_invalid_regex_identifies_filter_field(self) -> None:
        with self.assertRaises(RpcError) as raised:
            self.call("list", kind_regex="(")
        self.assertEqual(raised.exception.code, INVALID_PARAMS)
        self.assertEqual(raised.exception.data["field"], "kind_regex")
        self.bridge.call.assert_not_called()

    def test_til_paths_include_the_requested_directory(self) -> None:
        root = SimpleNamespace(name="local", desc="Local types", nbases=0)
        ida = Mock()
        ida.get_idati.return_value = root
        ida.load_til.return_value = root
        self.bridge.call.side_effect = lambda action, **kwargs: action()
        with patch.dict(sys.modules, {"ida_typeinf": ida}):
            self.call("til_store", name="example", directory="scratch")
            self.call("til_load", name="example", directory="scratch")
        filename = os.path.abspath(os.path.join("scratch", "example"))
        ida.store_til.assert_called_once_with(root, None, filename)
        ida.load_til.assert_called_once_with(filename)
        ida.free_til.assert_called_once_with(root)
