"""Export the decompiler's microcode and its control-flow graph."""

from idasrv.api import _ops_hexrays
from idasrv.api._hexrays_ir import MICROCODE_MATURITIES
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="hexrays.microcode",
    group="hexrays",
    summary="Export microcode blocks, graph edges and typed operands.",
    description=(
        "Generates microcode for the containing function at the requested maturity. "
        "Pages blocks and the instructions within each block independently."
    ),
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"]},
            "maturity": {
                "type": "string",
                "enum": list(MICROCODE_MATURITIES),
                "default": "lvars",
                "description": "Hex-Rays optimization stage. lvars is the final microcode stage.",
            },
            "block_id": {"type": "integer", "minimum": 0, "description": "Select one block by its native ID."},
            "offset": {"type": "integer", "minimum": 0, "default": 0, "description": "Offset in matching blocks."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 64, "default": 8},
            "instruction_offset": {
                "type": "integer", "minimum": 0, "default": 0,
                "description": "Offset in the matching instructions within each returned block.",
            },
            "instruction_limit": {
                "type": "integer", "minimum": 1, "maximum": 512, "default": 64,
                "description": "Maximum matching instructions to return per block.",
            },
            "address_regex": {"type": "string", "description": "Case-insensitive regex on block start or end."},
            "block_regex": {"type": "string", "description": "Case-insensitive regex on the decimal block ID."},
            "op_regex": {
                "type": "string",
                "description": "Case-insensitive regex on the opcode name of top-level instructions in each block.",
            },
        },
        "required": ["ea"],
    },
    handler=_ops_hexrays.microcode,
    returns={
        "type": "object",
        "description": RESULT_DESCRIPTIONS["hexrays.microcode"],
        "properties": {
            "schema_version": {"const": 1},
            "ea": {"type": "string"},
            "maturity": {"type": "string"},
            "block_count": {"type": "integer"},
            "total": {"type": "integer"},
            "offset": {"type": "integer"},
            "count": {"type": "integer"},
            "next_offset": {"type": ["integer", "null"]},
            "operands_truncated": {"type": "boolean"},
            "blocks": {"type": "array", "items": {"$ref": "#/$defs/block"}},
        },
        "required": [
            "schema_version", "ea", "maturity", "block_count", "total", "offset", "count",
            "next_offset", "operands_truncated", "blocks",
        ],
        "$defs": {
            "block": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer"},
                    "start": {"type": ["string", "null"]},
                    "end": {"type": ["string", "null"]},
                    "kind": {"type": "string"},
                    "flags": {"type": "integer"},
                    "predecessors": {"type": "array", "items": {"type": "integer"}},
                    "successors": {"type": "array", "items": {"type": "integer"}},
                    "instruction_count": {"type": "integer"},
                    "instruction_total": {"type": "integer"},
                    "instruction_offset": {"type": "integer"},
                    "next_instruction_offset": {"type": ["integer", "null"]},
                    "instructions": {
                        "type": "array",
                        "items": {
                            "$ref": "#/$defs/instruction",
                            "properties": {"index": {"type": "integer"}},
                            "required": ["index"],
                        },
                    },
                },
                "required": [
                    "id", "start", "end", "kind", "flags", "predecessors", "successors",
                    "instruction_count", "instruction_total", "instruction_offset",
                    "next_instruction_offset", "instructions",
                ],
            },
            "instruction": {
                "type": "object",
                "properties": {
                    "ea": {"type": ["string", "null"]},
                    "op": {"type": "string"},
                    "opcode": {"type": "integer"},
                    "flags": {"type": "integer"},
                    "operands": {
                        "type": "object",
                        "properties": {
                            "left": {"$ref": "#/$defs/operand"},
                            "right": {"$ref": "#/$defs/operand"},
                            "destination": {"$ref": "#/$defs/operand"},
                        },
                        "required": ["left", "right", "destination"],
                    },
                },
                "required": ["ea", "op", "opcode", "flags", "operands"],
            },
            "operand": {
                "type": ["object", "null"],
                "description": "An operand tag with kind-specific fields. Null denotes an empty operand.",
                "properties": {
                    "kind": {"type": "string"},
                    "kind_code": {"type": "integer"},
                    "size": {"type": ["integer", "null"]},
                    "flags": {"type": "integer"},
                    "value_number": {"type": ["integer", "null"]},
                    "instruction": {"$ref": "#/$defs/instruction"},
                    "target": {"$ref": "#/$defs/operand"},
                    "low": {"$ref": "#/$defs/operand"},
                    "high": {"$ref": "#/$defs/operand"},
                    "truncated": {"const": True},
                },
                "required": ["kind", "kind_code", "size", "flags", "value_number"],
            },
        },
    },
    errors=(REQUEST_REJECTED, TIMEOUT),
)
