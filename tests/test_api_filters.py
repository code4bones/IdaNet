from __future__ import annotations

import unittest
from types import SimpleNamespace

from idasrv.api.dbg import bpt_list, mem_map, modules, processes, regs, stack, threads
from idasrv.api.system import methods as system_methods
from idasrv.errors import INVALID_PARAMS, RpcError


class FakeDbg:
    def modules(self):
        return {
            "count": 2,
            "modules": [
                {"name": "libc.so.6", "base": "0x7f100000", "size": 100, "rebase_to": "0x0"},
                {"name": "libui.so", "base": "0x7e200000", "size": 200, "rebase_to": "0x0"},
            ],
        }

    def processes(self):
        return {
            "count": 2,
            "processes": [{"pid": 1, "name": "bash"}, {"pid": 2, "name": "SampleApp"}],
            "result": 0,
        }

    def threads(self):
        return {
            "count": 2,
            "current_tid": 10,
            "threads": [
                {"tid": 10, "name": "main", "current": True},
                {"tid": 11, "name": "worker", "current": False},
            ],
        }

    def regs(self, tid):
        return {
            "tid": 10,
            "count": 2,
            "registers": [
                {"index": 0, "name": "rax", "flags": 0, "class": 0, "type": "int", "value": 1},
                {"index": 1, "name": "rbx", "flags": 0, "class": 0, "type": "int", "value": 2},
            ],
        }

    def memory_map(self):
        return {
            "count": 2,
            "source": "procfs",
            "ranges": [
                {
                    "start": "0x400000",
                    "end": "0x401000",
                    "name": "[heap]",
                    "class": "DATA",
                    "base": "0x0",
                    "bitness": 2,
                    "perm": 6,
                },
                {
                    "start": "0x7f000000",
                    "end": "0x7f001000",
                    "name": "/lib/libc.so",
                    "class": "CODE",
                    "base": "0x0",
                    "bitness": 2,
                    "perm": 5,
                },
            ],
        }

    def bpt_list(self):
        return {
            "count": 2,
            "breakpoints": [
                {"index": 0, "ea": "0x401000", "condition": "rax == 0"},
                {"index": 1, "ea": "0x500000", "condition": None},
            ],
        }

    def stack(self, tid):
        return {
            "tid": 10,
            "ok": True,
            "count": 2,
            "frames": [
                {"callea": "0x1", "funcea": "0x401000", "fp": "0x7fff0000", "funcok": True},
                {"callea": "0x2", "funcea": "0x500000", "fp": "0x7fff1000", "funcok": True},
            ],
        }


class FakeRegistry:
    def list(self):
        return [
            {"name": "dbg.start", "group": "dbg", "summary": "start", "kind": "job"},
            {"name": "idb.functions", "group": "idb", "summary": "functions", "kind": "sync"},
        ]


class ApiFilterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ctx = SimpleNamespace(
            dbg=FakeDbg(),
            registry=FakeRegistry(),
            instance=SimpleNamespace(instance_id="SampleApp"),
        )

    def test_modules_filter_by_name_and_address(self) -> None:
        result = modules.handle(self.ctx, {"name_regex": "\\.SO"})
        self.assertEqual([row["name"] for row in result["modules"]], ["libc.so.6", "libui.so"])
        self.assertEqual(result["count"], 2)

        result = modules.handle(self.ctx, {"name_regex": "libui"})
        self.assertEqual([row["name"] for row in result["modules"]], ["libui.so"])
        self.assertEqual(result["count"], 1)

        result = modules.handle(self.ctx, {"address_regex": "0x7f"})
        self.assertEqual([row["name"] for row in result["modules"]], ["libc.so.6"])

    def test_processes_filter_by_regex_and_contains(self) -> None:
        result = processes.handle(self.ctx, {"name_regex": "sample"})
        self.assertEqual([row["name"] for row in result["processes"]], ["SampleApp"])

        result = processes.handle(self.ctx, {"name_contains": "app", "name_regex": "^S"})
        self.assertEqual([row["name"] for row in result["processes"]], ["SampleApp"])

    def test_threads_filter_preserves_current_tid(self) -> None:
        result = threads.handle(self.ctx, {"name_regex": "WORK"})
        self.assertEqual([row["name"] for row in result["threads"]], ["worker"])
        self.assertEqual(result["current_tid"], 10)
        self.assertEqual(result["count"], 1)

    def test_registers_filter_by_regex_and_exact_name(self) -> None:
        result = regs.handle(self.ctx, {"name_regex": "^R"})
        self.assertEqual([row["name"] for row in result["registers"]], ["rax", "rbx"])

        result = regs.handle(self.ctx, {"name": "RAX"})
        self.assertEqual([row["name"] for row in result["registers"]], ["rax"])

    def test_memory_map_filter_by_name_class_and_address(self) -> None:
        result = mem_map.handle(self.ctx, {"name_regex": "libc"})
        self.assertEqual([row["name"] for row in result["ranges"]], ["/lib/libc.so"])

        result = mem_map.handle(self.ctx, {"class_regex": "^data$"})
        self.assertEqual([row["name"] for row in result["ranges"]], ["[heap]"])

        result = mem_map.handle(self.ctx, {"address_regex": "0x7f0"})
        self.assertEqual([row["name"] for row in result["ranges"]], ["/lib/libc.so"])

    def test_breakpoints_filter_by_ea_and_condition(self) -> None:
        result = bpt_list.handle(self.ctx, {"ea_regex": "0x40"})
        self.assertEqual([row["ea"] for row in result["breakpoints"]], ["0x401000"])

        result = bpt_list.handle(self.ctx, {"condition_regex": "RAX"})
        self.assertEqual([row["ea"] for row in result["breakpoints"]], ["0x401000"])

    def test_stack_filter_by_any_frame_address(self) -> None:
        result = stack.handle(self.ctx, {"address_regex": "0x401"})
        self.assertEqual([row["funcea"] for row in result["frames"]], ["0x401000"])
        self.assertEqual(result["count"], 1)

    def test_system_methods_filter_by_name_regex(self) -> None:
        result = system_methods.describe_methods(self.ctx, {"name_regex": "^DBG\\."})
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["methods"][0]["name"], "dbg.start")

    def test_bad_regex_is_invalid_params(self) -> None:
        with self.assertRaises(RpcError) as raised:
            modules.handle(self.ctx, {"name_regex": "("})
        self.assertEqual(raised.exception.code, INVALID_PARAMS)
        self.assertEqual(raised.exception.data, {"field": "name_regex"})


if __name__ == "__main__":
    unittest.main()
