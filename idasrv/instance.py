"""Instance identity and loopback discovery files."""

from __future__ import annotations

import json
import ntpath
import os
import sys
import time
from pathlib import Path
from typing import Any

import ida_ida
import ida_kernwin
import ida_loader
import ida_nalt

from .bridge import IDABridge
from .log import debug


def _safe(fn: Any, default: Any = None) -> Any:
    try:
        value = fn()
        return default if value is None else value
    except Exception:
        return default


def _basename(value: str) -> str:
    return ntpath.basename(value.replace("/", "\\")).strip()


def _binary_instance_id(info: "InstanceInfo") -> str:
    name = _basename(info.root_filename)
    if not name:
        name = _basename(info.input_path)
    if not name:
        name = _basename(info.idb_path)
        lowered = name.lower()
        for suffix in (".i64", ".idb"):
            if lowered.endswith(suffix):
                name = name[: -len(suffix)]
                break
    return name or "ida"


class InstanceInfo:
    """Binary-name identity of one IDA database context."""

    def __init__(self) -> None:
        self.instance_id = ""
        self.pid = os.getpid()
        self.dbctx_id = 0
        self.dbctx_qty = 0
        self.idb_path = ""
        self.input_path = ""
        self.root_filename = ""
        self.kernel_version = ""
        self.inf_version = 0
        self.processor = ""
        self.file_type = 0
        self.os_type = 0
        self.app_type = 0
        self.start_ea = 0
        self.main_ea = 0
        self.min_ea = 0
        self.max_ea = 0
        self.abibits = 0
        self.started_at = time.time()
        self.host = "127.0.0.1"
        self.port = 0
        self.python_version = sys.version.replace("\n", " ")

    @classmethod
    def build(cls, bridge: IDABridge) -> "InstanceInfo":
        info = cls()
        values = bridge.call(info._collect, write=False, description="instance info")
        for key, value in values.items():
            if hasattr(info, key):
                setattr(info, key, value)
        info.instance_id = _binary_instance_id(info)
        return info

    def _collect(self) -> dict[str, Any]:
        try:
            dbctx_id = int(ida_ida.get_dbctx_id())
        except Exception:
            dbctx_id = 0
        try:
            dbctx_qty = int(ida_ida.get_dbctx_qty())
        except Exception:
            dbctx_qty = 0
        return {
            "dbctx_id": dbctx_id,
            "dbctx_qty": dbctx_qty,
            "idb_path": _safe(lambda: ida_loader.get_path(ida_loader.PATH_TYPE_IDB), ""),
            "input_path": _safe(ida_nalt.get_input_file_path, ""),
            "root_filename": _safe(ida_nalt.get_root_filename, ""),
            "kernel_version": _safe(ida_kernwin.get_kernel_version, ""),
            "inf_version": int(_safe(ida_ida.inf_get_version, 0)),
            "processor": _safe(ida_ida.inf_get_procname, ""),
            "file_type": int(_safe(ida_ida.inf_get_filetype, 0)),
            "os_type": int(_safe(ida_ida.inf_get_ostype, 0)),
            "app_type": int(_safe(ida_ida.inf_get_apptype, 0)),
            "start_ea": int(_safe(ida_ida.inf_get_start_ea, 0)),
            "main_ea": int(_safe(ida_ida.inf_get_main, 0)),
            "min_ea": int(_safe(ida_ida.inf_get_min_ea, 0)),
            "max_ea": int(_safe(ida_ida.inf_get_max_ea, 0)),
            "abibits": int(_safe(ida_ida.inf_get_abibits, 0)),
        }

    def snapshot(self) -> dict[str, Any]:
        from .util import address

        return {
            "instance_id": self.instance_id,
            "pid": self.pid,
            "dbctx_id": self.dbctx_id,
            "dbctx_qty": self.dbctx_qty,
            "idb_path": self.idb_path,
            "input_path": self.input_path,
            "root_filename": self.root_filename,
            "kernel_version": self.kernel_version,
            "inf_version": self.inf_version,
            "processor": self.processor,
            "file_type": self.file_type,
            "os_type": self.os_type,
            "app_type": self.app_type,
            "start_ea": address(self.start_ea),
            "main_ea": address(self.main_ea),
            "min_ea": address(self.min_ea),
            "max_ea": address(self.max_ea),
            "abibits": self.abibits,
            "started_at": self.started_at,
            "host": self.host,
            "port": self.port,
            "python_version": self.python_version,
        }


class InstanceRegistry:
    """Publishes the port and identity for local discovery."""

    def __init__(self) -> None:
        self.directory = Path.home() / ".idapro" / "idasrv" / "instances"

    def publish(self, info: InstanceInfo) -> Path:
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass
        self._remove_stale_for_current_db(info)
        target = self.directory / ("%s.json" % info.instance_id)
        temp = target.with_suffix(".json.tmp")
        payload = info.snapshot()
        payload["discovery_version"] = 1
        data = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)
        with open(temp, "w", encoding="utf-8") as fh:
            fh.write(data)
        try:
            os.chmod(temp, 0o600)
        except OSError:
            pass
        os.replace(temp, target)
        debug("published instance %s on %s:%d" % (info.instance_id, info.host, info.port))
        return target

    def unpublish(self, info: InstanceInfo) -> None:
        target = self.directory / ("%s.json" % info.instance_id)
        try:
            target.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            debug("could not remove discovery file: %r" % exc)

    def _remove_stale_for_current_db(self, info: InstanceInfo) -> None:
        try:
            paths = list(self.directory.glob("*.json"))
        except OSError:
            return
        for path in paths:
            if path.name == ("%s.json" % info.instance_id):
                continue
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    old = json.load(fh)
                if (
                    int(old.get("pid", -1)) == info.pid
                    and int(old.get("dbctx_id", -2)) == info.dbctx_id
                ):
                    path.unlink()
            except Exception:
                continue

