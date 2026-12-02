"""Convert native Hex-Rays trees and block arrays to JSON-ready data."""

from __future__ import annotations

import re
from typing import Any

from idasrv.api._shared import tinfo_text
from idasrv.util import MAX_U64, address, regex_search, regex_search_any

MAX_OPERAND_DEPTH = 64
MICROCODE_MATURITIES = (
    "generated", "preoptimized", "locopt", "calls", "glbopt1", "glbopt2", "glbopt3", "lvars",
)


def ir_address(ea: int) -> str | None:
    return address(ea) if 0 <= ea < MAX_U64 else None


def _type_text(tif: Any) -> str | None:
    return tinfo_text(tif) if not tif.empty() else None


def _constant_names(hx: Any, *prefixes: str) -> dict[int, str]:
    names = {}
    for name, value in vars(hx).items():
        if name.startswith(prefixes) and type(value) is int:
            # IDAPython declares canonical constants before aliases such as cot_last.
            names.setdefault(value, name)
    return names


def _next_offset(offset: int, count: int, total: int) -> int | None:
    return offset + count if offset + count < total else None


def _expression_parts(item: Any, op: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Read only the active fields of cexpr_t's native unions."""
    data: dict[str, Any] = {"type": _type_text(item.type), "flags": int(item.exflags)}
    if op == "cot_call":
        args = item.a
        data["call_flags"] = int(args.flags)
        data["callee_type"] = _type_text(args.functype)
        return data, {"callee": (item.x,), "arguments": args}
    if op == "cot_tern":
        return data, {"condition": (item.x,), "then": (item.y,), "else": (item.z,)}
    if op == "cot_insn":
        return data, {"statement": (item.insn,)}
    if op == "cot_num":
        data["value"] = hex(int(item.n.value(item.type)))
    elif op == "cot_fnum":
        value = item.fpc
        data.update(value=str(value.fnum), size=int(value.nbytes))
    elif op == "cot_str":
        data["value"] = item.string
    elif op == "cot_obj":
        data["object_ea"] = ir_address(item.obj_ea)
    elif op == "cot_var":
        data["lvar_index"] = int(item.v.idx)
    elif op == "cot_helper":
        data["name"] = item.helper
    elif op in {"cot_memref", "cot_memptr"}:
        base_type = item.x.type
        if op == "cot_memptr":
            base_type = base_type.get_pointed_object()
        member_key = "member_index" if base_type.is_union() else "member_offset"
        data[member_key] = int(item.m)
    if op in {"cot_ptr", "cot_memptr"}:
        data["access_size"] = int(item.ptrsize)

    # IDAPython's x/y accessors check the opcode before reading the union.
    left, right = item.x, item.y
    if op == "cot_idx":
        return data, {"base": (left,), "index": (right,)}
    if op in {"cot_memref", "cot_memptr"}:
        return data, {"base": (left,)}
    if right is not None:
        return data, {"left": (left,), "right": (right,)}
    return data, {"operand": (left,)} if left is not None else {}


def _statement_parts(item: Any, op: str) -> tuple[dict[str, Any], dict[str, Any]]:
    if op == "cit_block":
        return {}, {"statements": item.cblock}
    if op == "cit_expr":
        return {}, {"expression": (item.cexpr,)}
    if op == "cit_if":
        branch = item.cif
        return {}, {"condition": (branch.expr,), "then": (branch.ithen,), "else": (branch.ielse,)}
    if op == "cit_for":
        loop = item.cfor
        return {}, {"init": (loop.init,), "condition": (loop.expr,), "step": (loop.step,), "body": (loop.body,)}
    if op in {"cit_while", "cit_do"}:
        loop = item.cwhile if op == "cit_while" else item.cdo
        return {}, {"condition": (loop.expr,), "body": (loop.body,)}
    if op == "cit_switch":
        return {}, {"expression": (item.cswitch.expr,), "cases": item.cswitch.cases}
    if op == "cit_return":
        return {}, {"value": (item.creturn.expr,)}
    if op == "cit_goto":
        return {"target_label": int(item.cgoto.label_num)}, {}
    if op == "cit_asm":
        return {"addresses": [ir_address(ea) for ea in item.casm]}, {}
    if op == "cit_try":
        handler = item.ctry
        return {"is_wind": bool(handler.is_wind)}, {"statements": handler, "catches": handler.catchs}
    if op == "cit_throw":
        return {}, {"value": (item.cthrow.expr,)}
    return {}, {}


def _ctree_parts(
    item: Any, role: str | None, names: dict[int, str],
) -> tuple[dict[str, Any], dict[str, Any]]:
    if role == "catches":
        caught = list(item.exprs)
        return {
            "kind": "catch",
            "op": "catch",
            "opcode": None,
            "ea": None,
            "label": None,
            "data": {"catch_all": bool(item.is_catch_all()), "types": [expr.fake_type or None for expr in caught]},
        }, {"objects": (expr.obj for expr in caught), "statements": item}

    opcode = int(item.op)
    op = names.get(opcode, "unknown")
    is_expr = item.is_expr()
    data, children = _expression_parts(item, op) if is_expr else _statement_parts(item, op)
    if role == "cases":
        values = [hex(item.value(index)) for index in range(item.size())]
        data.update(case_values=values, default=not values)
    return {
        "kind": "expression" if is_expr else "statement",
        "op": op,
        "opcode": opcode,
        "ea": ir_address(item.ea),
        "label": int(item.label_num) if item.label_num >= 0 else None,
        "data": data,
    }, children


def ctree_page(
    hx: Any, cfunc: Any, offset: int, limit: int,
    op_regex: re.Pattern | None, address_regex: re.Pattern | None,
) -> dict[str, Any]:
    names = _constant_names(hx, "cot_", "cit_")
    maturity_names = _constant_names(hx, "CMAT_")
    stack = [(cfunc.body, None, None)]
    examined = 0
    total = 0
    nodes = []
    while stack:
        item, parent, role = stack.pop()
        node, groups = _ctree_parts(item, role, names)
        node_id = examined
        examined += 1
        if parent is not None:
            parent["children"][role].append(node_id)
        on_page = False
        if regex_search(op_regex, node["op"]) and regex_search(address_regex, node["ea"]):
            on_page = offset <= total < offset + limit
            total += 1
        if on_page:
            node.update(id=node_id, children={key: [] for key in groups})
            nodes.append(node)
        for group, children in reversed(list(groups.items())):
            for child in reversed(list(children)):
                if child is not None:
                    stack.append((child, node if on_page else None, group))

    return {
        "schema_version": 1,
        "maturity": maturity_names.get(int(cfunc.maturity), "unknown"),
        "root_id": 0,
        "node_count": examined,
        "total": total,
        "offset": offset,
        "count": len(nodes),
        "next_offset": _next_offset(offset, len(nodes), total),
        "nodes": nodes,
    }


def _location(location: Any) -> dict[str, Any]:
    data = {"kind_code": int(location.atype())}
    if location.is_reg1():
        data.update(register=int(location.reg1()), offset=int(location.regoff()))
    elif location.is_reg2():
        data["registers"] = [int(location.reg1()), int(location.reg2())]
    elif location.is_stkoff():
        data["stack_offset"] = int(location.stkoff())
    elif location.is_ea():
        data["ea"] = ir_address(location.get_ea())
    elif location.is_rrel():
        relative = location.get_rrel()
        data.update(register=int(relative.reg), offset=int(relative.off))
    return data


class MicrocodePage:
    """Serialize a page while retaining the owning mba_t for all native reads."""

    def __init__(self, hx: Any, mba: Any) -> None:
        self.hx = hx
        self.mba = mba
        self.opcodes = _constant_names(hx, "m_")
        self.operand_kinds = _constant_names(hx, "mop_")
        self.block_kinds = _constant_names(hx, "BLT_")
        self.maturity_names = _constant_names(hx, "MMAT_")
        self.operands_truncated = False

    def _instruction(self, instruction: Any, depth: int) -> dict[str, Any]:
        opcode = int(instruction.opcode)
        return {
            "ea": ir_address(instruction.ea),
            "op": self.opcodes.get(opcode, "unknown"),
            "opcode": opcode,
            "flags": int(instruction.iprops),
            "operands": {
                "left": self._operand(instruction.l, depth),
                "right": self._operand(instruction.r, depth),
                "destination": self._operand(instruction.d, depth),
            },
        }

    def _operand(self, operand: Any, depth: int) -> dict[str, Any] | None:
        if operand.t == self.hx.mop_z:
            return None
        kind_code = int(operand.t)
        kind = self.operand_kinds.get(kind_code, "unknown")
        size = int(operand.size)
        row: dict[str, Any] = {
            "kind": kind,
            "kind_code": kind_code,
            "size": size if size >= 0 else None,
            "flags": int(operand.oprops),
            "value_number": int(operand.valnum) or None,
        }
        if depth >= MAX_OPERAND_DEPTH and kind in {"mop_d", "mop_f", "mop_a", "mop_p"}:
            self.operands_truncated = True
            return {**row, "truncated": True}

        if kind == "mop_r":
            row["register"] = int(operand.r)
            if size > 0:
                row["name"] = self.hx.get_mreg_name(operand.r, size)
        elif kind == "mop_n":
            row["value"] = hex(int(operand.nnn.value))
        elif kind == "mop_str":
            row["value"] = operand.cstr
        elif kind == "mop_d":
            row["instruction"] = self._instruction(operand.d, depth + 1)
        elif kind == "mop_S":
            row["stack_offset"] = int(operand.s.off)
        elif kind == "mop_v":
            row["ea"] = ir_address(operand.g)
        elif kind == "mop_b":
            row["block_id"] = int(operand.b)
        elif kind == "mop_f":
            row.update(self._call_info(operand.f, depth + 1))
        elif kind == "mop_l":
            local = operand.l
            index = int(local.idx)
            row.update(lvar_index=index, offset=int(local.off))
            if 0 <= index < len(self.mba.vars):
                row["name"] = self.mba.vars[index].name
        elif kind == "mop_a":
            target = operand.a
            row.update(target=self._operand(target, depth + 1), input_size=int(target.insize),
                       output_size=int(target.outsize))
        elif kind == "mop_h":
            row["name"] = operand.helper
        elif kind == "mop_c":
            cases = operand.c
            row["cases"] = [
                {"block_id": int(target), "values": [hex(value) for value in values]}
                for target, values in zip(cases.targets, cases.values, strict=True)
            ]
        elif kind == "mop_fn":
            row["value"] = str(operand.fpc.fnum)
        elif kind == "mop_p":
            row.update(low=self._operand(operand.pair.lop, depth + 1),
                       high=self._operand(operand.pair.hop, depth + 1))
        elif kind == "mop_sc":
            scattered = operand.scif
            row.update(name=scattered.name, type=_type_text(scattered.type), parts=[
                {"offset": int(part.off), "size": int(part.size), "location": _location(part)}
                for part in scattered.scattered()
            ])
        else:
            row["text"] = operand.dstr()
        return row

    def _call_info(self, call: Any, depth: int) -> dict[str, Any]:
        return {
            "callee_ea": ir_address(call.callee),
            "calling_convention": int(call.cc),
            "return_type": _type_text(call.return_type),
            "arguments": [
                {"name": arg.name, "ea": ir_address(arg.ea), "type": _type_text(arg.type),
                 "value": self._operand(arg, depth)}
                for arg in call.args
            ],
            "return_registers": [self._operand(reg, depth) for reg in call.retregs],
        }

    def _block(
        self, block: Any, offset: int, limit: int, op_regex: re.Pattern | None,
    ) -> dict[str, Any]:
        instructions = []
        total = 0
        index = 0
        instruction = block.head
        while instruction is not None:
            op = self.opcodes.get(int(instruction.opcode), "unknown")
            if regex_search(op_regex, op):
                if offset <= total < offset + limit:
                    instructions.append({"index": index, **self._instruction(instruction, 0)})
                total += 1
            index += 1
            instruction = instruction.next
        return {
            "id": int(block.serial),
            "start": ir_address(block.start),
            "end": ir_address(block.end),
            "kind": self.block_kinds.get(int(block.type), "unknown"),
            "flags": int(block.flags),
            "predecessors": [int(item) for item in block.predset],
            "successors": [int(item) for item in block.succset],
            "instruction_count": index,
            "instruction_total": total,
            "instruction_offset": offset,
            "next_instruction_offset": _next_offset(offset, len(instructions), total),
            "instructions": instructions,
        }

    def collect(
        self, block_id: int | None, offset: int, limit: int, instruction_offset: int, instruction_limit: int,
        address_regex: re.Pattern | None, block_regex: re.Pattern | None, op_regex: re.Pattern | None,
    ) -> dict[str, Any]:
        total = 0
        blocks = []
        indices = range(self.mba.qty) if block_id is None else (block_id,)
        for index in indices:
            block = self.mba.get_mblock(index)
            if regex_search(block_regex, block.serial) and regex_search_any(
                address_regex, ir_address(block.start), ir_address(block.end),
            ):
                if offset <= total < offset + limit:
                    blocks.append(self._block(block, instruction_offset, instruction_limit, op_regex))
                total += 1
        return {
            "schema_version": 1,
            "maturity": self.maturity_names.get(
                int(self.mba.maturity), "MMAT_UNKNOWN",
            ).removeprefix("MMAT_").lower(),
            "block_count": int(self.mba.qty),
            "total": total,
            "offset": offset,
            "count": len(blocks),
            "next_offset": _next_offset(offset, len(blocks), total),
            "operands_truncated": self.operands_truncated,
            "blocks": blocks,
        }
