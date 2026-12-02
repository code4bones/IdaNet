from __future__ import annotations

import sys
import types
import unittest


class _MemoryInfo:
    def __init__(
        self,
        start_ea: int = 0x1000,
        end_ea: int = 0x2000,
        name: str = "test",
        sclass: str = "CODE",
        sbase: int = 0x1000,
        bitness: int = 2,
        perm: int = 5,
    ) -> None:
        self.start_ea = start_ea
        self.end_ea = end_ea
        self.name = name
        self.sclass = sclass
        self.sbase = sbase
        self.bitness = bitness
        self.perm = perm


class _FakeVector(list):
    def at(self, index: int):
        return self[index]


class _FakeDbg:
    def __init__(self) -> None:
        self.loaded = True
        self.rc = 1
        self.rows: list[_MemoryInfo] = []
        self.vectors: list[_FakeVector] = []
        self.request_queue_runs = 0

    def dbg_is_loaded(self) -> bool:
        return self.loaded

    def get_dbg_memory_info(self, info: _FakeVector) -> int:
        self.vectors.append(info)
        if self.rc == 1 and not len(info):
            info.extend(self.rows)
        return self.rc

    def get_current_thread(self) -> int:
        return 4242

    def run_requests(self) -> bool:
        self.request_queue_runs += 1
        return False


class _FakeIdd:
    def __init__(self) -> None:
        self.meminfo_vec_t = _FakeVector
        self.memory_rows: list[tuple] = []

    def dbg_get_memory_info(self) -> list[tuple]:
        return self.memory_rows


class _FakeBridge:
    def __init__(self) -> None:
        self.calls: list[tuple[str, bool]] = []

    def call(self, fn, *, write: bool = False, timeout=None, description="") -> object:
        self.calls.append((description, write))
        return fn()


class DebuggerMemoryMapTests(unittest.TestCase):
    def setUp(self) -> None:
        fake_dbg = types.ModuleType("ida_dbg")
        fake_dbg.DBG_Hooks = object
        sys.modules.setdefault("ida_dbg", fake_dbg)
        sys.modules.setdefault("ida_idd", types.ModuleType("ida_idd"))

        from idasrv import debugger

        self.debugger = debugger
        self._old_dbg = debugger.ida_dbg
        self._old_idd = debugger.ida_idd
        self._old_proc_maps = debugger._proc_maps_rows
        self.dbg = _FakeDbg()
        self.idd = _FakeIdd()
        debugger.ida_dbg = self.dbg
        debugger.ida_idd = self.idd
        debugger._proc_maps_rows = lambda tid: []
        self.bridge = _FakeBridge()
        self.controller = debugger.DebuggerController(self.bridge, None, "test-instance")

    def tearDown(self) -> None:
        self.debugger.ida_dbg = self._old_dbg
        self.debugger.ida_idd = self._old_idd
        self.debugger._proc_maps_rows = self._old_proc_maps

    def test_memory_map_uses_native_vector(self) -> None:
        self.dbg.rows = [_MemoryInfo()]

        result = self.controller.memory_map()

        self.assertEqual(result["count"], 1)
        self.assertEqual(result["source"], "ida_dbg")
        self.assertEqual(result["ranges"][0]["start"], "0x1000")
        self.assertEqual(result["ranges"][0]["name"], "test")
        self.assertEqual(self.bridge.calls, [("dbg.mem_map", True)])

    def test_memory_map_reuses_vector_on_no_changes(self) -> None:
        self.dbg.rc = -6

        self.controller.memory_map()
        self.controller.memory_map()

        self.assertEqual(len(self.dbg.vectors), 2)
        self.assertIs(self.dbg.vectors[0], self.dbg.vectors[1])

    def test_memory_map_falls_back_to_ida_idd_list(self) -> None:
        self.dbg.rc = -6
        self.idd.memory_rows = [(0x3000, 0x4000, "lib.so", "", 0, 2, 5)]

        result = self.controller.memory_map()

        self.assertEqual(result["count"], 1)
        self.assertEqual(result["source"], "ida_idd")
        self.assertEqual(result["ranges"][0]["start"], "0x3000")
        self.assertEqual(result["ranges"][0]["name"], "lib.so")

    def test_memory_map_falls_back_to_procfs(self) -> None:
        self.dbg.rc = -6
        self.debugger._proc_maps_rows = lambda tid: [
            {
                "start": "0x5000",
                "end": "0x6000",
                "name": "/proc/map",
                "class": "",
                "base": "0x0",
                "bitness": 2,
                "perm": 6,
            }
        ]

        result = self.controller.memory_map()

        self.assertEqual(result["count"], 1)
        self.assertEqual(result["source"], "procfs")
        self.assertEqual(result["ranges"][0]["name"], "/proc/map")

    def test_memory_map_rejects_unloaded_debugger(self) -> None:
        self.dbg.loaded = False

        with self.assertRaises(self.debugger.RpcError):
            self.controller.memory_map()

    def test_post_request_runs_ida_request_queue(self) -> None:
        calls: list[str] = []

        def request() -> bool:
            calls.append("request")
            return True

        self.debugger._post_request(request)

        self.assertEqual(calls, ["request"])
        self.assertEqual(self.dbg.request_queue_runs, 1)

    def test_post_request_skips_queue_when_request_is_rejected(self) -> None:
        calls: list[str] = []

        def request() -> bool:
            calls.append("request")
            return False

        self.debugger._post_request(request)

        self.assertEqual(calls, ["request"])
        self.assertEqual(self.dbg.request_queue_runs, 0)


if __name__ == "__main__":
    unittest.main()
