from __future__ import annotations

import importlib
import unittest
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

from idasrv.api.base import MethodSpec
from idasrv.errors import INTERNAL_ERROR, METHOD_NOT_FOUND, RpcError
from idasrv.registry import MethodRegistry


def spec(name: str) -> MethodSpec:
    return MethodSpec(name=name, group="test", summary=name, handler=lambda ctx, params: None)


class RegistryTests(unittest.TestCase):
    def test_register_get_and_list(self) -> None:
        registry = MethodRegistry()
        registry.register(spec("z.method"))
        registry.register(spec("a.method"))
        self.assertEqual(registry.names(), ["a.method", "z.method"])
        self.assertEqual(registry.get("z.method").name, "z.method")
        self.assertEqual([row["name"] for row in registry.list()], ["a.method", "z.method"])

    def test_duplicate_is_rejected(self) -> None:
        registry = MethodRegistry()
        registry.register(spec("same"))
        with self.assertRaises(RpcError) as raised:
            registry.register(spec("same"))
        self.assertEqual(raised.exception.code, INTERNAL_ERROR)

    def test_unknown_method(self) -> None:
        with self.assertRaises(RpcError) as raised:
            MethodRegistry().get("missing")
        self.assertEqual(raised.exception.code, METHOD_NOT_FOUND)

    def test_specs_returns_registered_specs(self) -> None:
        registry = MethodRegistry()
        item = spec("a.method")
        registry.register(item)
        self.assertEqual(registry.specs(), [item])

    def test_load_collects_method_specs(self) -> None:
        module = ModuleType("idasrv.api.fake")
        module.METHOD = spec("fake.method")
        item = SimpleNamespace(name="idasrv.api.fake")
        with patch("pkgutil.walk_packages", return_value=[item]):
            with patch.object(importlib, "import_module", return_value=module):
                registry = MethodRegistry()
                registry.load()
        self.assertEqual(registry.names(), ["fake.method"])

    def test_all_methods_are_discoverable_without_ida(self) -> None:
        registry = MethodRegistry()
        registry.load()
        self.assertEqual(len(registry.names()), 148)
        self.assertEqual(registry.get("rpc.discover").group, "system")
        for name in ("idb.function_get", "types.list", "hexrays.ctree", "hexrays.microcode", "analysis.save"):
            self.assertEqual(registry.get(name).kind, "sync")


if __name__ == "__main__":
    unittest.main()
