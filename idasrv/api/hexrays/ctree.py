"""Export the decompiler's ctree."""

from idasrv.api import _ops_hexrays
from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, TIMEOUT
from idasrv.help import RESULT_DESCRIPTIONS


METHOD = MethodSpec(
    name="hexrays.ctree",
    group="hexrays",
    summary="Export ctree as a table of typed nodes with ordered child references.",
    description=(
        "Decompiles the containing function and pages its ctree nodes in preorder. "
        "Node IDs and child references are assigned before filtering."
    ),
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"]},
            "offset": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 250},
            "op_regex": {"type": "string", "description": "Case-insensitive regex on the node opcode name."},
            "address_regex": {"type": "string", "description": "Case-insensitive regex on the node address."},
        },
        "required": ["ea"],
    },
    handler=_ops_hexrays.ctree,
    returns={
        "type": "object",
        "description": RESULT_DESCRIPTIONS["hexrays.ctree"],
        "properties": {
            "schema_version": {"const": 1},
            "ea": {"type": "string"},
            "maturity": {"type": "string"},
            "root_id": {"type": "integer"},
            "node_count": {"type": "integer"},
            "total": {"type": "integer"},
            "offset": {"type": "integer"},
            "count": {"type": "integer"},
            "next_offset": {"type": ["integer", "null"]},
            "nodes": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "integer"},
                        "kind": {"enum": ["statement", "expression", "catch"]},
                        "op": {"type": "string"},
                        "opcode": {"type": ["integer", "null"]},
                        "ea": {"type": ["string", "null"]},
                        "label": {"type": ["integer", "null"]},
                        "data": {"type": "object", "description": "Fields specific to op."},
                        "children": {
                            "type": "object",
                            "additionalProperties": {"type": "array", "items": {"type": "integer"}},
                        },
                    },
                    "required": ["id", "kind", "op", "opcode", "ea", "label", "data", "children"],
                },
            },
        },
        "required": [
            "schema_version", "ea", "maturity", "root_id", "node_count", "total",
            "offset", "count", "next_offset", "nodes",
        ],
    },
    errors=(REQUEST_REJECTED, TIMEOUT),
)
