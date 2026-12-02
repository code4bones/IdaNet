"""Persistent runtime settings for the local IDA RPC service."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any, Mapping


SETTINGS_VERSION = 1
DEFAULT_SETTINGS_PATH = Path.home() / ".idapro" / "idasrv" / "settings.json"


class SettingsError(ValueError):
    """Raised when a setting value cannot be parsed or validated."""


def _parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _parse_optional_int(value: Any, name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, str):
        value = value.strip()
        if not value or value.lower() in {"auto", "none", "default"}:
            return None
    try:
        return int(value, 0) if isinstance(value, str) else int(value)
    except (TypeError, ValueError) as exc:
        raise SettingsError("%s must be an integer or blank" % name) from exc


def _parse_int(value: Any, name: str) -> int:
    if isinstance(value, str):
        value = value.strip()
    try:
        return int(value, 0) if isinstance(value, str) else int(value)
    except (TypeError, ValueError) as exc:
        raise SettingsError("%s must be an integer" % name) from exc


def _parse_float(value: Any, name: str) -> float:
    if isinstance(value, str):
        value = value.strip()
    try:
        return float(value)
    except (TypeError, ValueError) as exc:
        raise SettingsError("%s must be a number" % name) from exc


@dataclass(frozen=True)
class ServiceSettings:
    """Effective service settings.

    ``port`` is an exact port request. ``None`` means that the server walks the
    ``port_base`` .. ``port_base + port_count - 1`` range.
    """

    port: int | None = None
    port_base: int = 13370
    port_count: int = 10
    max_body: int = 32 * 1024 * 1024
    sse_keepalive: float = 15.0
    bridge_timeout: float = 10.0
    debug: bool = False
    ida_msg: bool = True

    def validated(self) -> "ServiceSettings":
        if self.port is not None and not (0 <= self.port <= 65535):
            raise SettingsError("IDASRV_PORT must be between 0 and 65535")
        if not (1 <= self.port_base <= 65535):
            raise SettingsError("IDASRV_PORT_BASE must be between 1 and 65535")
        if not (1 <= self.port_count <= 1000):
            raise SettingsError("IDASRV_PORT_COUNT must be between 1 and 1000")
        if self.port is None and self.port_base + self.port_count - 1 > 65535:
            raise SettingsError("IDASRV_PORT_BASE + IDASRV_PORT_COUNT exceeds port 65535")
        if not (1 <= self.max_body <= 2 * 1024 * 1024 * 1024):
            raise SettingsError("IDASRV_MAX_BODY must be between 1 and 2147483648")
        if not (1.0 <= self.sse_keepalive <= 3600.0):
            raise SettingsError("IDASRV_SSE_KEEPALIVE must be between 1 and 3600 seconds")
        if not (0.1 <= self.bridge_timeout <= 3600.0):
            raise SettingsError("IDASRV_BRIDGE_TIMEOUT must be between 0.1 and 3600 seconds")
        return self

    def candidate_ports(self) -> list[int]:
        if self.port is not None:
            return [int(self.port)]
        return list(
            range(
                int(self.port_base),
                int(self.port_base) + max(1, int(self.port_count)),
            )
        )

    def restart_required(self, other: "ServiceSettings") -> bool:
        return (
            self.port,
            self.port_base,
            self.port_count,
            self.max_body,
            self.sse_keepalive,
            self.bridge_timeout,
        ) != (
            other.port,
            other.port_base,
            other.port_count,
            other.max_body,
            other.sse_keepalive,
            other.bridge_timeout,
        )

    def as_mapping(self, *, env_names: bool = True) -> dict[str, Any]:
        if env_names:
            return {
                "IDASRV_PORT": self.port,
                "IDASRV_PORT_BASE": self.port_base,
                "IDASRV_PORT_COUNT": self.port_count,
                "IDASRV_MAX_BODY": self.max_body,
                "IDASRV_SSE_KEEPALIVE": self.sse_keepalive,
                "IDASRV_BRIDGE_TIMEOUT": self.bridge_timeout,
                "IDASRV_DEBUG": int(self.debug),
                "IDASRV_IDA_MSG": int(self.ida_msg),
            }
        return {field.name: getattr(self, field.name) for field in fields(self)}

    @classmethod
    def from_mapping(cls, values: Mapping[str, Any]) -> "ServiceSettings":
        allowed = {field.name for field in fields(cls)}
        normalized: dict[str, Any] = {}
        for key, value in values.items():
            field_name = key.lower()
            if field_name.startswith("idasrv_"):
                field_name = field_name[len("idasrv_") :]
            if field_name not in allowed:
                continue
            normalized[field_name] = value

        defaults = cls()
        return cls(
            port=(
                _parse_optional_int(normalized["port"], "IDASRV_PORT")
                if "port" in normalized
                else defaults.port
            ),
            port_base=(
                _parse_int(normalized["port_base"], "IDASRV_PORT_BASE")
                if "port_base" in normalized
                else defaults.port_base
            ),
            port_count=(
                _parse_int(normalized["port_count"], "IDASRV_PORT_COUNT")
                if "port_count" in normalized
                else defaults.port_count
            ),
            max_body=(
                _parse_int(normalized["max_body"], "IDASRV_MAX_BODY")
                if "max_body" in normalized
                else defaults.max_body
            ),
            sse_keepalive=(
                _parse_float(normalized["sse_keepalive"], "IDASRV_SSE_KEEPALIVE")
                if "sse_keepalive" in normalized
                else defaults.sse_keepalive
            ),
            bridge_timeout=(
                _parse_float(normalized["bridge_timeout"], "IDASRV_BRIDGE_TIMEOUT")
                if "bridge_timeout" in normalized
                else defaults.bridge_timeout
            ),
            debug=(
                _parse_bool(normalized["debug"])
                if "debug" in normalized
                else defaults.debug
            ),
            ida_msg=(
                _parse_bool(normalized["ida_msg"])
                if "ida_msg" in normalized
                else defaults.ida_msg
            ),
        ).validated()

    @classmethod
    def from_environment(cls, environ: Mapping[str, str] | None = None) -> "ServiceSettings":
        environ = os.environ if environ is None else environ
        values = {
            key: value
            for key, value in environ.items()
            if key.startswith("IDASRV_") and key not in {"IDASRV_BRIDGE_PUMP"}
        }
        try:
            return cls.from_mapping(values)
        except SettingsError:
            return cls()


class SettingsStore:
    """Thread-safe settings holder with JSON persistence."""

    def __init__(
        self,
        path: Path | None = None,
        *,
        environ: Mapping[str, str] | None = None,
        settings: ServiceSettings | None = None,
    ) -> None:
        self.path = Path(path) if path is not None else DEFAULT_SETTINGS_PATH
        self._lock = threading.RLock()
        if settings is not None:
            self._settings = settings.validated()
        else:
            self._settings = self._load(environ)

    def _load(self, environ: Mapping[str, str] | None) -> ServiceSettings:
        settings = ServiceSettings.from_environment(environ)
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except FileNotFoundError:
            return settings
        except (OSError, ValueError):
            return settings
        if not isinstance(payload, dict):
            return settings
        values = payload.get("settings", payload)
        if not isinstance(values, dict):
            return settings
        try:
            return ServiceSettings.from_mapping(values)
        except SettingsError:
            return settings

    def get(self) -> ServiceSettings:
        with self._lock:
            return self._settings

    def update(self, **changes: Any) -> ServiceSettings:
        with self._lock:
            current = self._settings
            try:
                updated = replace(current, **changes).validated()
            except TypeError as exc:
                raise SettingsError(str(exc)) from exc
            self._write(updated)
            self._settings = updated
            set_active_settings(updated)
            return updated

    def set(self, settings: ServiceSettings, *, persist: bool = True) -> ServiceSettings:
        with self._lock:
            updated = settings.validated()
            if persist:
                self._write(updated)
            self._settings = updated
            set_active_settings(updated)
            return updated

    def reload(self) -> ServiceSettings:
        with self._lock:
            self._settings = self._load(None)
            set_active_settings(self._settings)
            return self._settings

    def _write(self, settings: ServiceSettings) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        payload = {
            "version": SETTINGS_VERSION,
            "settings": settings.as_mapping(env_names=True),
        }
        fd, temp_name = tempfile.mkstemp(
            prefix=".settings-",
            suffix=".json.tmp",
            dir=str(self.path.parent),
            text=True,
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
                handle.write("\n")
            try:
                os.chmod(temp_name, 0o600)
            except OSError:
                pass
            os.replace(temp_name, self.path)
        finally:
            try:
                os.unlink(temp_name)
            except FileNotFoundError:
                pass


_active_lock = threading.RLock()
_active_store: SettingsStore | None = None


def set_active_store(store: SettingsStore) -> SettingsStore:
    global _active_store
    with _active_lock:
        _active_store = store
        set_active_settings(store.get())
    return store


def active_store() -> SettingsStore:
    global _active_store
    with _active_lock:
        if _active_store is None:
            _active_store = SettingsStore()
        return _active_store


_active_settings: ServiceSettings | None = None


def set_active_settings(settings: ServiceSettings) -> None:
    global _active_settings
    with _active_lock:
        _active_settings = settings


def active_settings() -> ServiceSettings:
    global _active_settings
    with _active_lock:
        if _active_settings is None:
            _active_settings = active_store().get()
        return _active_settings
