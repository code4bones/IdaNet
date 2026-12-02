from __future__ import annotations

import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from idasrv.errors import INVALID_PARAMS, RpcError
from idasrv.registry import MethodRegistry


class HexRaysTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = MethodRegistry()
        cls.registry.load()

    def setUp(self) -> None:
        self.bridge = Mock()
        self.ctx = SimpleNamespace(bridge=self.bridge)

    def call(self, method, **params):
        return self.registry.get("hexrays." + method).handler(self.ctx, params)

    def test_mutations_use_write_bridge(self) -> None:
        addr = {"ea": "0x1000"}
        var = {**addr, "index": 0}
        methods = {
            "lvar_rename": {**var, "new_name": "value"},
            "lvar_comment_set": {**var, "comment": ""},
            "lvar_type_set": {**var, "decl": "int"},
            "comment_set": {**addr, "comment": ""},
            "cache_invalidate": addr,
            "cache_clear": {},
        }
        for method, params in methods.items():
            with self.subTest(method=method):
                self.call(method, **params)
                self.assertIs(self.bridge.call.call_args.kwargs["write"], True)

    def test_lvar_filter_runs_before_pagination(self) -> None:
        def variable(name):
            return SimpleNamespace(
                name=name, cmt="", type=lambda: SimpleNamespace(empty=lambda: True), width=4,
                defea=0x1004, is_arg_var=False, is_result_var=False, has_user_name=False,
                has_user_type=False,
            )

        cfunc = SimpleNamespace(get_lvars=lambda: [variable(name) for name in ["argc", "v1", "v2"]])
        self.bridge.call.side_effect = lambda action, **kwargs: action()
        with patch.dict("sys.modules", {"ida_funcs": Mock(), "ida_hexrays": Mock()}):
            with patch("idasrv.api._ops_hexrays.cfunc_for_ea", return_value=(0x1000, cfunc)):
                result = self.call("lvars", ea=0x1001, name_regex="^V", offset=1, limit=1)
        self.assertEqual((result["ea"], result["total"], result["count"]), ("0x1000", 2, 1))
        self.assertEqual(result["lvars"][0]["index"], 2)

    def test_invalid_regex_identifies_filter_field(self) -> None:
        with self.assertRaises(RpcError) as raised:
            self.call("lvars", ea=1, type_regex="(")
        self.assertEqual(raised.exception.code, INVALID_PARAMS)
        self.assertEqual(raised.exception.data["field"], "type_regex")
        self.bridge.call.assert_not_called()

    def test_ctree_keeps_preorder_ids_and_edges_across_filtered_pages(self) -> None:
        hx = SimpleNamespace(cit_block=70, cit_return=71, cot_num=61, CMAT_FINAL=8)
        integer = SimpleNamespace(empty=lambda: False, dstr=lambda: "uint64_t")

        def statement(op, **fields):
            return SimpleNamespace(op=op, is_expr=lambda: False, ea=0x1000, label_num=-1, **fields)

        def returned(value):
            expr = SimpleNamespace(
                op=hx.cot_num, is_expr=lambda: True, ea=0x1001, label_num=-1,
                type=integer, exflags=0, x=None, y=None, n=SimpleNamespace(value=lambda tif: value),
            )
            return statement(hx.cit_return, creturn=SimpleNamespace(expr=expr))

        root = statement(hx.cit_block, cblock=[returned(1), returned(0xFFFFFFFFFFFFFFFF)])
        cfunc = SimpleNamespace(body=root, maturity=hx.CMAT_FINAL)
        self.bridge.call.side_effect = lambda action, **kwargs: action()
        with patch.dict("sys.modules", {"ida_funcs": Mock(), "ida_hexrays": hx}):
            with patch("idasrv.api._ops_hexrays.cfunc_for_ea", return_value=(0x1000, cfunc)):
                page = self.call("ctree", ea=0x1001, limit=1)
                filtered = self.call("ctree", ea=0x1001, op_regex="CIT_RETURN", offset=1, limit=1)
                values = self.call("ctree", ea=0x1001, op_regex="cot_num", offset=1, limit=1)

        self.assertEqual(page["nodes"][0]["children"], {"statements": [1, 3]})
        self.assertEqual((page["node_count"], page["next_offset"]), (5, 1))
        self.assertEqual((filtered["total"], filtered["next_offset"]), (2, None))
        self.assertEqual(filtered["nodes"][0]["id"], 3)
        self.assertEqual(filtered["nodes"][0]["children"], {"value": [4]})
        self.assertEqual(values["nodes"][0]["data"]["value"], "0xffffffffffffffff")
        self.assertIs(self.bridge.call.call_args.kwargs["write"], False)
        json.dumps(values, allow_nan=False)

    def test_microcode_pages_instructions_and_builds_early_graph(self) -> None:
        empty = SimpleNamespace(t=0)
        number = SimpleNamespace(t=1, size=8, oprops=0, valnum=0, nnn=SimpleNamespace(value=2**64 - 1))

        def instruction(opcode, left=empty, next=None):
            return SimpleNamespace(opcode=opcode, iprops=0, ea=0x1004, l=left, r=empty, d=empty, next=next)

        expression = SimpleNamespace(t=2, size=8, oprops=0, valnum=1, d=instruction(4, number))
        head = instruction(3, next=instruction(4, number, instruction(4, expression)))
        blocks = [
            SimpleNamespace(serial=0, start=0x1000, end=0x1000, type=1, flags=0, predset=[], succset=[1], head=None),
            SimpleNamespace(serial=1, start=0x1000, end=0x1008, type=1, flags=0, predset=[0], succset=[], head=head),
        ]
        mba = SimpleNamespace(qty=2, maturity=1, get_mblock=blocks.__getitem__, build_graph=Mock(return_value=0))
        hx = SimpleNamespace(
            mop_z=0, mop_n=1, mop_d=2, m_nop=3, m_mov=4, BLT_STOP=1,
            MMAT_GENERATED=1, MMAT_LOCOPT=3, DECOMP_NO_WAIT=0, MERR_OK=0,
            gen_microcode=Mock(return_value=mba), init_hexrays_plugin=lambda: True,
            hexrays_failure_t=Mock(), mba_ranges_t=Mock(),
        )
        funcs = SimpleNamespace(get_func=lambda ea: SimpleNamespace(start_ea=0x1000))
        self.bridge.call.side_effect = lambda action, **kwargs: action()
        with patch.dict("sys.modules", {"ida_funcs": funcs, "ida_hexrays": hx}):
            result = self.call("microcode", ea=0x1004, maturity="generated", block_regex="1",
                               op_regex="^M_MOV$", instruction_offset=1, instruction_limit=1)
            mba.build_graph.assert_called_once_with()
            with patch("idasrv.api._hexrays_ir.MAX_OPERAND_DEPTH", 0):
                limited = self.call("microcode", ea=0x1004, maturity="generated", block_id=1,
                                    instruction_offset=2)
        self.assertEqual((result["ea"], result["maturity"], result["block_count"]), ("0x1000", "generated", 2))
        self.assertEqual(result["total"], 1)
        block = result["blocks"][0]
        self.assertEqual((block["id"], block["predecessors"]), (1, [0]))
        self.assertEqual((block["instruction_count"], block["instruction_total"]), (3, 2))
        self.assertIsNone(block["next_instruction_offset"])
        insn = block["instructions"][0]
        self.assertEqual(insn["index"], 2)
        nested = insn["operands"]["left"]["instruction"]
        self.assertEqual(nested["operands"]["left"]["value"], "0xffffffffffffffff")
        self.assertIsNone(nested["operands"]["right"])
        self.assertTrue(limited["operands_truncated"])
        operand = limited["blocks"][0]["instructions"][0]["operands"]["left"]
        self.assertTrue(operand["truncated"])
        self.assertNotIn("instruction", operand)
        self.assertIs(self.bridge.call.call_args.kwargs["write"], False)
        json.dumps(result, allow_nan=False)

    def test_ir_parameter_errors_are_reported_before_calling_ida(self) -> None:
        for method, field, value in [
            ("ctree", "op_regex", "("),
            ("microcode", "block_regex", "["),
            ("microcode", "instruction_limit", 0),
            ("microcode", "maturity", "MMAT_GENERATED"),
        ]:
            with self.subTest(method=method, field=field):
                with self.assertRaises(RpcError) as raised:
                    self.call(method, ea=1, **{field: value})
                self.assertEqual(raised.exception.code, INVALID_PARAMS)
                self.assertEqual(raised.exception.data["field"], field)
        self.bridge.call.assert_not_called()
