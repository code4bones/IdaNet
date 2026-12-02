from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

from idasrv.api.base import MethodSpec
from idasrv.errors import (
    DEBUGGER_BUSY,
    INVALID_PARAMS,
    PROCESS_NOT_SUSPENDED,
    TIMEOUT,
    RpcError,
)
from idasrv.help import (
    JOB_RESULT_DESCRIPTIONS,
    RESULT_DESCRIPTIONS,
    build_catalogue,
    build_method_help,
)
from idasrv.registry import MethodRegistry


def noop(ctx, params):
    return None


def mem_read_spec() -> MethodSpec:
    return MethodSpec(
        name="dbg.mem_read",
        group="dbg",
        summary="Read debuggee memory.",
        handler=noop,
        params={
            "type": "object",
            "properties": {
                "ea": {"type": ["integer", "string"]},
                "size": {"type": "integer", "minimum": 1, "maximum": 16},
            },
            "required": ["ea", "size"],
        },
    )


def start_spec() -> MethodSpec:
    return MethodSpec(
        name="dbg.start",
        group="dbg",
        summary="Start a debuggee.",
        handler=noop,
        kind="job",
        params={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "timeout_ms": {"type": "integer", "default": 60000},
                "wait": {"type": "boolean", "default": False},
            },
        },
    )


class HelpTests(unittest.TestCase):
    def test_catalogue_groups_methods_and_parameter_names(self) -> None:
        result = build_catalogue([mem_read_spec(), start_spec()], "SampleApp")
        self.assertEqual(result["count"], 2)
        self.assertEqual([group["name"] for group in result["groups"]], ["dbg"])
        methods = {item["name"]: item for item in result["methods"]}
        self.assertEqual(methods["dbg.mem_read"]["required_params"], ["ea", "size"])
        self.assertEqual(methods["dbg.start"]["required_params"], [])
        self.assertEqual(methods["dbg.start"]["optional_params"], ["path", "timeout_ms", "wait"])

    def test_catalogue_filters_by_kind(self) -> None:
        result = build_catalogue([mem_read_spec(), start_spec()], "SampleApp", kind="job")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["methods"][0]["name"], "dbg.start")

    def test_catalogue_filters_by_name_regex(self) -> None:
        result = build_catalogue(
            [mem_read_spec(), start_spec()],
            "SampleApp",
            name_regex=re.compile("START", re.IGNORECASE),
        )
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["methods"][0]["name"], "dbg.start")

    def test_catalogue_rejects_unknown_group(self) -> None:
        with self.assertRaises(RpcError) as raised:
            build_catalogue([mem_read_spec()], "SampleApp", group="missing")
        self.assertEqual(raised.exception.code, INVALID_PARAMS)

    def test_method_help_lists_required_optional_output_and_errors(self) -> None:
        result = build_method_help(mem_read_spec(), "SampleApp")
        self.assertEqual(result["parameters"]["required"], ["ea", "size"])
        self.assertEqual(result["parameters"]["optional"], [])
        self.assertEqual(result["parameters"]["items"][0]["description"], "Address. Accepts an integer or a hexadecimal string such as 0x401000.")
        self.assertIn("base64", result["returns"]["description"])
        codes = {item["code"] for item in result["errors"]}
        self.assertIn(INVALID_PARAMS, codes)
        self.assertIn(PROCESS_NOT_SUSPENDED, codes)

    def test_job_help_describes_ticket_workflow(self) -> None:
        result = build_method_help(start_spec(), "SampleApp")
        self.assertEqual(result["returns"]["type"], "job")
        self.assertIn("process_start", result["returns"]["job_result"])
        self.assertTrue(result["job"]["non_blocking"])
        codes = {item["code"] for item in result["errors"]}
        self.assertIn(DEBUGGER_BUSY, codes)
        self.assertIn(TIMEOUT, codes)

    def test_defer_is_advertised_on_supported_reads_only(self) -> None:
        registry = MethodRegistry()
        registry.load()
        for name in ("idb.strings", "idb.search_name", "hexrays.ctree"):
            with self.subTest(name=name):
                spec = registry.get(name)
                detail = build_method_help(spec, "SampleApp")
                self.assertEqual(detail["kind"], "sync")
                self.assertTrue(detail["supports_defer"])
                self.assertFalse(detail["parameters"]["schema"]["properties"]["defer"]["default"])
                self.assertEqual(detail["deferred"]["result_method"], "jobs.result")
                self.assertTrue(spec.describe()["supports_defer"])
        control = build_method_help(registry.get("dbg.continue"), "SampleApp")
        self.assertFalse(control["supports_defer"])
        self.assertNotIn("defer", control["parameters"]["schema"]["properties"])


class HelpCoverageTests(unittest.TestCase):
    def test_every_registered_method_is_documented(self) -> None:
        api_root = Path(__file__).resolve().parents[1] / "idasrv" / "api"
        methods: dict[str, tuple[str, str]] = {}
        for path in api_root.rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in tree.body:
                if not isinstance(node, ast.Assign):
                    continue
                if not any(
                    isinstance(target, ast.Name) and target.id == "METHOD"
                    for target in node.targets
                ):
                    continue
                if not isinstance(node.value, ast.Call):
                    continue
                keywords = {item.arg: item.value for item in node.value.keywords if item.arg}
                name = ast.literal_eval(keywords["name"])
                summary = ast.literal_eval(keywords["summary"])
                kind = ast.literal_eval(keywords.get("kind", ast.Constant("sync")))
                self.assertTrue(summary, "%s has no summary" % name)
                self.assertNotIn(name, methods, "duplicate MethodSpec for %s" % name)
                methods[name] = (kind, str(path))

        self.assertTrue(methods)
        for name, (kind, path) in methods.items():
            documented = (
                name in JOB_RESULT_DESCRIPTIONS
                if kind == "job"
                else name in RESULT_DESCRIPTIONS
            )
            self.assertTrue(documented, "%s has no result documentation in %s" % (name, path))


if __name__ == "__main__":
    unittest.main()
