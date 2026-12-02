"""Recursive method discovery and lookup."""

from __future__ import annotations

import importlib
import pkgutil
import threading
from typing import Any

from .api.base import MethodSpec
from .errors import INTERNAL_ERROR, METHOD_NOT_FOUND, RpcError
from .log import log


class MethodRegistry:
    def __init__(self) -> None:
        self._methods: dict[str, MethodSpec] = {}
        self._lock = threading.RLock()

    def load(self) -> None:
        import idasrv.api as api_package

        for module_info in pkgutil.walk_packages(
            api_package.__path__, api_package.__name__ + "."
        ):
            short_name = module_info.name.rsplit(".", 1)[-1]
            if short_name.startswith("_"):
                continue
            try:
                module = importlib.import_module(module_info.name)
            except Exception as exc:
                log("failed to import %s: %s" % (module_info.name, exc))
                continue
            spec = getattr(module, "METHOD", None)
            if spec is None:
                continue
            if not isinstance(spec, MethodSpec):
                log("ignoring invalid METHOD in %s" % module_info.name)
                continue
            self.register(spec)

    def register(self, spec: MethodSpec) -> None:
        with self._lock:
            if spec.name in self._methods:
                raise RpcError(
                    INTERNAL_ERROR,
                    "duplicate RPC method %s" % spec.name,
                    {"method": spec.name},
                )
            self._methods[spec.name] = spec

    def get(self, name: str) -> MethodSpec:
        with self._lock:
            spec = self._methods.get(name)
        if spec is None:
            raise RpcError(
                METHOD_NOT_FOUND,
                "unknown method %s" % name,
                {"method": name},
            )
        return spec

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._methods[name].describe() for name in sorted(self._methods)]

    def specs(self) -> list[MethodSpec]:
        with self._lock:
            return [self._methods[name] for name in sorted(self._methods)]

    def names(self) -> list[str]:
        with self._lock:
            return sorted(self._methods)

