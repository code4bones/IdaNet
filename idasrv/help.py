"""Agent-oriented documentation generated from registered method specifications."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import re
from typing import Any

from .api.base import MethodSpec
from .errors import (
    DEBUGGER_BUSY,
    DEBUGGER_NOT_LOADED,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    JOB_CANCELLED,
    JOB_NOT_FINISHED,
    JOB_NOT_FOUND,
    METHOD_NOT_FOUND,
    PROCESS_NOT_SUSPENDED,
    REQUEST_REJECTED,
    SHUTTING_DOWN,
    TIMEOUT,
    invalid_params,
)


GROUP_DESCRIPTIONS = {
    "analysis": "Database lifecycle, undo and redo, database flags and autoanalysis queues.",
    "dbg": (
        "Debugger control: process lifecycle, execution, breakpoints, registers, "
        "threads, stack, modules and memory."
    ),
    "idb": (
        "IDA database inspection and editing: symbols, bytes, comments, segments, "
        "functions, entries, cross-references, disassembly and decompilation."
    ),
    "hexrays": "Decompiler metadata, ctree, microcode, local variables, pseudocode comments and cache.",
    "jobs": "Tickets and results for debugger operations and deferred reads.",
    "script": "Arbitrary Python execution inside the IDA process (full local control).",
    "system": "Service discovery, documentation, health and lifecycle.",
    "types": "Local types, structure and enum members, function prototypes and type libraries.",
}

PARAMETER_DESCRIPTIONS = {
    "ea": "Address. Accepts an integer or a hexadecimal string such as 0x401000.",
    "size": "Size in bytes, unless the method documents another unit.",
    "count": "Maximum number of items to return.",
    "tid": "Thread ID. Omit to use the current debuggee thread.",
    "pid": "Operating-system process ID.",
    "event_id": "IDA debugger event identifier used by attach; -1 lets IDA choose.",
    "job_id": "Job ticket ID returned by an asynchronous method.",
    "timeout_ms": "Maximum time to wait for the operation, in milliseconds.",
    "wait": "If true, block this call until the job finishes or wait_timeout_ms expires.",
    "wait_timeout_ms": "Maximum blocking time when wait=true, in milliseconds.",
    "path": "Executable path. Omit to use the input file associated with the current IDB.",
    "args": "Command-line arguments passed to the debuggee.",
    "sdir": "Working directory for the debuggee.",
    "debugger": "IDA debugger backend name, for example linux or gdb.",
    "remote": "Use a remote debugger connection.",
    "name": "Symbolic name or identifier, depending on the method.",
    "value": "Register value. Accepts an integer or an integer string.",
    "condition": "Breakpoint condition expression; null clears the condition.",
    "type": "Numeric type/flag value whose exact meaning depends on the method.",
    "flags": "Numeric flags passed to the underlying IDA API.",
    "state": "Optional job-state filter.",
    "name_contains": "Case-insensitive process-name filter.",
    "data": "Base64-encoded bytes for dbg.mem_write.",
    "data_hex": "Hexadecimal bytes for dbg.mem_write, for example deadbeef.",
    "offset": "Zero-based result offset for pagination.",
    "limit": "Maximum number of rows to return.",
    "minlen": "Minimum string length.",
    "only_7bit": "Restrict results to 7-bit strings.",
    "limit_per_module": "Maximum imported symbols returned for each module.",
    "module_contains": "Case-insensitive module-name filter.",
    "direction": "Cross-reference direction: to, from or both.",
    "code_only": "Return only cross-references originating in code.",
    "events": "Debugger event kinds to wait for.",
    "capture_stdout": "Capture stdout and stderr into the result object.",
    "filename": "Filename shown in Python tracebacks.",
    "code": "Python source executed inside the IDA process.",
    "name_regex": (
        "Case-insensitive Python regex searched against name fields with re.search "
        "(not an exact match). Inline flags can override case sensitivity."
    ),
    "text_regex": "Case-insensitive Python regex searched against text values with re.search.",
    "address_regex": (
        "Case-insensitive regex searched against textual addresses such as 0x401000. "
        "Useful for filtering an address prefix or a range of high bits."
    ),
    "class_regex": "Case-insensitive regex searched against class/type labels.",
    "module_regex": "Case-insensitive regex searched against module names.",
    "symbol_regex": "Case-insensitive regex searched against imported symbol names.",
    "ea_regex": "Case-insensitive regex searched against textual breakpoint addresses.",
    "condition_regex": "Case-insensitive regex searched against breakpoint conditions.",
    "method_regex": "Case-insensitive regex searched against job method names.",
    "start": "Inclusive start address as an integer or hexadecimal string.",
    "end": "Exclusive end address as an integer or hexadecimal string.",
    "from": "Source address of the cross-reference.",
    "to": "Target address of the cross-reference.",
    "paragraph": "Segment base paragraph. Omit to use zero.",
    "perm": "Segment permission bits (execute=1, write=2, read=4).",
    "bitness": "IDA segment addressing mode (0 for 16-bit, 1 for 32-bit, 2 for 64-bit).",
    "ordinal": "Numeric IDA entry or type ordinal.",
    "forwarder": "Forwarding target associated with an entry ordinal.",
    "makecode": "Ask IDA to create an instruction for the entry point.",
    "disable_mask": "IDA demangler flags that suppress selected name components.",
    "demreq": "IDA demangler request mode.",
    "strtype": "IDA string type constant. Defaults to STRTYPE_C.",
    "alignment": "IDA alignment exponent for an alignment item.",
    "pattern": "Byte pattern in IDA's binary search syntax.",
    "sflag": "IDA search flags. Omit for a forward search.",
    "x": "Column position supplied to IDA text search.",
    "y": "Listing line position supplied to IDA text search.",
    "locals_size": "Size of local variables in bytes.",
    "saved_regs_size": "Size of saved registers in bytes.",
    "args_size": "Argument bytes purged on return.",
    "delete": "Remove the function frame when true.",
    "expand": "Allow IDA to schedule deletion of the unreferenced target instruction.",
    "user": "Preserve the cross-reference through reanalysis.",
    "decl": "C declaration or type expression, as specified by the method.",
    "library": "Loaded type library name. Omit to use Local Types.",
    "directory": "Directory for reading or writing a type library.",
    "index": "Zero-based index in the method's source list.",
    "member": "Name of the structure, union or enum member.",
    "offset_bits": "Member offset measured in bits.",
    "comment": "Comment text. An empty string clears an existing comment where supported.",
    "call_convention": "IDA calling convention constant.",
    "close_views": "Close pseudocode views for the invalidated function when true.",
    "final_pass": "Run IDA's final analysis pass over the range.",
    "analyze_parents": "Include parent functions when reanalyzing a tail chunk.",
    "flag": "IDA database flag.",
    "enabled": "Desired database flag state.",
}

RESULT_DESCRIPTIONS = {
    "analysis.save": "Object {path, ok}.",
    "analysis.reload": "Object {path, is_remote, ok}.",
    "analysis.flush": "Object {status}. status is the integer returned by IDA.",
    "analysis.undo": "Object {ok}. ok reports whether IDA completed the operation.",
    "analysis.redo": "Object {ok}. ok reports whether IDA completed the operation.",
    "analysis.undo_point": "Object {label, ok}.",
    "analysis.auto_wait": "Object {ok}. ok reports whether IDA completed the operation.",
    "analysis.auto_wait_range": "Object {start, end, steps, ok}. steps is -1 if cancelled.",
    "analysis.plan_and_wait": "Object {start, end, ok}.",
    "analysis.busy": "Object {busy}.",
    "analysis.db_flag_get": "Object {flag, enabled}.",
    "analysis.db_flag_set": "Object {flag, enabled}.",
    "analysis.function_reanalyze": "Object {ea, queued}. ea is the selected chunk start.",
    "hexrays.status": "Object {available, version}. version is null when unavailable.",
    "hexrays.decompile_info": "Object {ea, prototype, lvar_count, line_count, warnings[]}. Each warning contains ea, id and text.",
    "hexrays.ctree": (
        "Object {schema_version, ea, maturity, root_id, node_count, total, offset, count, next_offset, nodes[]}. "
        "Each node has id, kind, op, opcode, ea, label, data and children. "
        "Each children key is a role and its value is an ordered array of node IDs. "
        "IDs use unfiltered preorder and may refer to other pages. total counts filtered nodes."
    ),
    "hexrays.microcode": (
        "Object {schema_version, ea, maturity, block_count, total, offset, count, next_offset, "
        "operands_truncated, blocks[]}. Each block has id, start/end, kind, flags, predecessor and successor "
        "ID arrays and a page of instructions. Instructions have index, ea, op, opcode, flags and "
        "operands {left, right, destination}. Each operand is null or an object tagged with kind and kind_code. "
        "Pass a block id with instruction_offset=next_instruction_offset to read the rest of that block."
    ),
    "hexrays.lvars": "Object {ea, total, offset, count, lvars[]}. Each variable contains index, name, comment, type, width, def_ea, argument, result, user_name and user_type.",
    "hexrays.lvar_rename": "Object {ea, index, name, ok}. name is the variable name before the edit.",
    "hexrays.lvar_type_set": "Object {ea, index, name, ok}. name is the variable name before the edit.",
    "hexrays.lvar_comment_set": "Object {ea, index, name, ok}. name is the variable name before the edit.",
    "hexrays.comment_get": "Object {ea, comment_ea, itp, comment}. An unset comment is an empty string.",
    "hexrays.comment_set": "Object {ea, comment_ea, itp, comment}. An unset comment is an empty string.",
    "hexrays.cache_has": "Object {ea, cached}.",
    "hexrays.cache_invalidate": "Object {ea, invalidated}. invalidated is true if the cache entry existed.",
    "hexrays.cache_clear": "Object {ok: true}.",
    "types.list": "Object {library, total, offset, count, types[]}. Type object with name, decl, kind and available size, tid and ordinal.",
    "types.get": "Type object with name, decl, kind and available size, tid and ordinal. Includes members and options for aggregates and enums, or prototype details for function types. Includes library.",
    "types.declare": "Object {ok, errors}. errors is the number of parser errors.",
    "types.apply": "Object {ea, ok}.",
    "types.delete": "Object {name, ok}.",
    "types.typedef": "Type object with name, decl, kind and available size, tid and ordinal. Includes ok.",
    "types.member_add": "Type object with name, decl, kind and available size, tid and ordinal. Includes members and options for aggregates and enums, or prototype details for function types. Includes ok.",
    "types.member_update": "Type object with name, decl, kind and available size, tid and ordinal. Includes members and options for aggregates and enums, or prototype details for function types. Includes ok.",
    "types.member_delete": "Type object with name, decl, kind and available size, tid and ordinal. Includes members and options for aggregates and enums, or prototype details for function types. Includes ok.",
    "types.enum_create": "Type object with name, decl, kind and available size, tid and ordinal. Includes members and options for aggregates and enums, or prototype details for function types. Includes ok.",
    "types.enum_member_add": "Type object with name, decl, kind and available size, tid and ordinal. Includes members and options for aggregates and enums, or prototype details for function types. Includes ok.",
    "types.enum_member_update": "Type object with name, decl, kind and available size, tid and ordinal. Includes members and options for aggregates and enums, or prototype details for function types. Includes ok.",
    "types.enum_member_delete": "Type object with name, decl, kind and available size, tid and ordinal. Includes members and options for aggregates and enums, or prototype details for function types. Includes ok.",
    "types.enum_options": "Type object with name, decl, kind and available size, tid and ordinal. Includes members and options for aggregates and enums, or prototype details for function types. Includes ok.",
    "types.prototype_get": "Object {ea, type, return_type, call_convention, arg_count, args[]}. Arguments include index, name, type, comment and flags.",
    "types.prototype_set": "Object {ea, type, return_type, call_convention, arg_count, args[]}. Arguments include index, name, type, comment and flags. Includes ok.",
    "types.arg_add": "Object {ea, type, return_type, call_convention, arg_count, args[]}. Arguments include index, name, type, comment and flags. Includes ok.",
    "types.arg_update": "Object {ea, type, return_type, call_convention, arg_count, args[]}. Arguments include index, name, type, comment and flags. Includes ok.",
    "types.arg_delete": "Object {ea, type, return_type, call_convention, arg_count, args[]}. Arguments include index, name, type, comment and flags. Includes ok.",
    "types.til_list": "Object {total, offset, count, libraries[]}. Each library contains name, description, base_count and local.",
    "types.til_add": "Object {name, status, ok}. status is the IDA add_til result code.",
    "types.til_delete": "Object {name, ok}.",
    "types.til_load": "Object {name, description, base_count}.",
    "types.til_store": "Object {library, name, ok}.",
    "types.get_at": "Object {ea, type}. type is null for an untyped address. Type object with name, decl, kind and available size, tid and ordinal. Includes members and options for aggregates and enums, or prototype details for function types.",
    "types.set_at": "Object {ea, ok}.",
    "idb.name_get": "Object {ea, name, short_name, long_name, ea_name}.",
    "idb.name_set": "Object {ea, name, ok}. name is the current database name after the call.",
    "idb.name_force": "Object {ea, name, ok}. name is the current database name, including any suffix assigned by IDA.",
    "idb.name_demangle": "Object {name, demangled}. An unavailable demangling is an empty string.",
    "idb.comment_get": "Object {ea, repeatable, comment}. An unset comment is returned as an empty string.",
    "idb.comment_set": "Object {ea, repeatable, ok}. ok reports whether IDA accepted the operation.",
    "idb.comment_func_get": "Object {ea, repeatable, comment}. An unset comment is returned as an empty string.",
    "idb.comment_func_set": "Object {ea, repeatable, ok}. ok reports whether IDA accepted the operation.",
    "idb.comment_extra_get": "Object {ea, what, comment}. An unset comment is returned as an empty string.",
    "idb.comment_extra_set": "Object {ea, what, ok}. ok reports whether IDA accepted the operation.",
    "idb.comment_extra_del": "Object {ea, what, ok}. ok reports whether IDA accepted the operation.",
    "idb.bytes_read": "Object {ea, size, encoding, data, hex}. data is base64-encoded.",
    "idb.bytes_write": "Object {ea, size, encoding, data, hex}. data is base64-encoded.",
    "idb.bytes_patch": "Object {ea, size, encoding, data, hex}. data is base64-encoded.",
    "idb.bytes_revert": "Object {ea, requested, reverted, ok}. ok is true when at least one patch was reverted.",
    "idb.bytes_original": "Object {ea, size, encoding, data, hex}. data is base64-encoded.",
    "idb.item_info": "Object {ea, size, flags, disasm, loaded, code, data, unknown, head, tail, strlit}.",
    "idb.item_make_code": "Object {ea, size, ok}. A zero size indicates failure.",
    "idb.item_make_data": "Object {ea, kind, size, ok}. ok reports whether IDA accepted the operation.",
    "idb.item_make_string": "Object {ea, size, strtype, ok}. ok reports whether IDA accepted the operation.",
    "idb.item_undefine": "Object {ea, size, ok}. ok reports whether IDA accepted the operation.",
    "idb.search_bytes": "Object {start, end, offset, count, matches[]}. Matches contain ea.",
    "idb.search_string": "Object {start, end, offset, count, matches[]}. Matches contain ea and text.",
    "idb.search_imm": "Object {start, end, offset, count, matches[]}. Matches contain ea and value.",
    "idb.search_text": "Object {start, end, offset, count, matches[]}. Matches contain ea and text.",
    "idb.search_name": "Object {total, offset, count, names[]}. Rows contain ea and name.",
    "idb.entries": "Object {total, offset, count, entries[]}. Rows contain index, ordinal, ea, name and forwarder.",
    "idb.entry_add": "Object {ea, ordinal, name, ok}. ok reports whether IDA accepted the operation.",
    "idb.entry_rename": "Object {ordinal, name, ok}. ok reports whether IDA accepted the operation.",
    "idb.entry_forwarder_set": "Object {ordinal, forwarder, ok}. ok reports whether IDA accepted the operation.",
    "idb.function_get": "Function metadata with ea, start, end, size, name, flags, bitness, frame, argsize and frregs.",
    "idb.function_add": "Object {ea, ok}. ok reports whether IDA accepted the operation.",
    "idb.function_delete": "Object {ea, ok}. ok reports whether IDA accepted the operation.",
    "idb.function_rename": "Object {ea, name, ok}. ok reports whether IDA accepted the operation.",
    "idb.function_bounds_set": "Function metadata with ea, start, end, size, name, flags, bitness, frame, argsize and frregs. Also includes ok and a changes map keyed by each attempted boundary.",
    "idb.function_flags": "Object {ea, flags, ok}. ok reports whether IDA accepted the operation.",
    "idb.function_chunks": "Object {total, offset, count, chunks[]}. Rows contain start, end, size and entry. The result also contains function ea.",
    "idb.function_frame": "Object {ea, has_frame, size, return_size, locals_size, saved_regs_size, args_size, ok}. ok reports whether IDA accepted the operation.",
    "idb.function_type_apply": "Object {ea, ok}. ok reports whether IDA accepted the operation.",
    "idb.segment_add": "Object {start, end, ok}. ok reports whether IDA accepted the operation.",
    "idb.segment_delete": "Object {start, ok}. ok reports whether IDA accepted the operation.",
    "idb.segment_update": "Segment metadata {start, end, size, name, class, perm, bitness, type, sel, flags, ok, changes}. changes maps attempted attributes to booleans.",
    "idb.xref_add": "Object {from, to, type, ok}. ok reports whether IDA accepted the operation.",
    "idb.xref_delete": "Object {from, to, ok, target_deletion_planned}. ok reports whether an existing reference was removed.",
    "system.help": (
        "Object with instance_id, count, usage, conventions, groups[] and a flat "
        "methods[] catalogue. Each method entry contains name, summary, kind, "
        "required_params and optional_params. Filters reduce the catalogue."
    ),
    "system.method_help": (
        "Method card containing summary, description, kind, required and optional "
        "parameters, parameter schema, expected return value, possible errors and "
        "job workflow when applicable."
    ),
    "system.methods": (
        "Object with instance_id, count, methods[] and a groups object. Each entry "
        "contains name, group, summary, kind and the raw JSON parameter schema. Filters "
        "reduce the catalogue."
    ),
    "rpc.discover": "Alias of system.methods with the same response shape.",
    "system.status": (
        "Instance snapshot plus server {host,port,loopback_only}, debugger status "
        "and method_count."
    ),
    "system.shutdown": "Object {shutting_down: true, instance_id}; the server stops shortly after.",
    "script.exec": (
        "Object {ok, stdout, stderr, result}. Python exceptions are returned with "
        "ok=false plus exception, error and traceback instead of being raised as RPC errors. "
        "If the snippet assigns a top-level result variable, it is returned in result."
    ),
    "jobs.list": "Object {instance_id, jobs[], count}; each job is a job snapshot. count is post-filter.",
    "jobs.status": (
        "Job snapshot with job_id, instance_id, method, state, timestamps, progress, "
        "result, error and cancel_requested. Deferred reads include deferred=true "
        "and result_available. Read their payload with jobs.result."
    ),
    "jobs.result": "The raw successful result of the completed job; a failed, cancelled or unfinished job raises an RPC error.",
    "jobs.wait": "Job snapshot plus wait_timed_out=false when terminal, or true when the wait deadline expired.",
    "jobs.cancel": "Current job snapshot with cancellation requested; queued jobs become cancelled immediately.",
    "idb.info": (
        "Instance snapshot plus function_count, segment_count, entry_count, "
        "import_module_count and string_count."
    ),
    "idb.functions": (
        "Object {total, offset, count, functions[]}; each function has index, ea, "
        "start, end, size, name and flags. total and pagination refer to the filtered list."
    ),
    "idb.segments": (
        "Object {count, segments[]}; each segment has index, start, end, size, name, "
        "class, perm, bitness, type, sel and flags. count is post-filter."
    ),
    "idb.imports": (
        "Object {total_module_count, module_count, modules[]}; each module has index, "
        "name, result, count and imports[] with ea, name and ordinal. module_count and "
        "count are post-filter; total_module_count is the unfiltered module count."
    ),
    "idb.strings": (
        "Object {total, offset, count, strings[]}; each string has ea, length, type and "
        "text. total and pagination refer to the filtered list."
    ),
    "idb.disasm": (
        "Object {start, count, items[]}; each item has ea, instruction size and "
        "tag-free disassembly text. count is post-filter."
    ),
    "idb.decompile": "Object {ea, name, text} where text is the Hex-Rays C-like function body.",
    "idb.xrefs": (
        "Object {ea, direction, count, xrefs[]}; each xref has from, to, type, "
        "iscode, user and direction. count is post-filter."
    ),
    "dbg.status": (
        "Object {loaded, name, process_state, process_state_name, busy, can_query, "
        "current_tid, ip, last_event}."
    ),
    "dbg.processes": (
        "Object {count, processes[], result}; each process has pid and name. count is post-filter."
    ),
    "dbg.threads": (
        "Object {count, current_tid, threads[]}; each thread has tid, name and current. "
        "count is post-filter."
    ),
    "dbg.modules": (
        "Object {count, modules[]}; each module has name, base, size and rebase_to. "
        "count is post-filter."
    ),
    "dbg.regs": (
        "Object {tid, count, registers[]}; each register has index, name, flags, class "
        "and a typed value (int/float/bool/bytes with value_hex or base64 when relevant). "
        "count is post-filter."
    ),
    "dbg.reg_set": "Object {name, ok: true} after the register was updated.",
    "dbg.stack": (
        "Object {tid, ok, count, frames[]}; each frame has callea, funcea, fp and funcok. "
        "count is post-filter."
    ),
    "dbg.mem_map": (
        "Object {count, ranges[], source}; each range has start, end, name, class, "
        "base, bitness and perm. source is ida_dbg, ida_idd or procfs. count is post-filter."
    ),
    "dbg.mem_read": (
        "Object {ea, requested_size, size, encoding: 'base64', data}; data contains "
        "the bytes read from debuggee memory."
    ),
    "dbg.mem_write": "Object {ea, size, ok: true} after bytes were written to debuggee memory.",
    "dbg.bpt_list": (
        "Object {count, breakpoints[]}; each breakpoint has index, ea, size, type, "
        "enabled, hardware, pass_count, flags and condition. count is post-filter."
    ),
    "dbg.bpt_add": "Object {ea, size, ok: true} after the breakpoint was created.",
    "dbg.bpt_del": "Object {ea, ok: true} after the breakpoint was deleted.",
    "dbg.bpt_enable": "Object {ea, ok: true} after the breakpoint was enabled.",
    "dbg.bpt_disable": "Object {ea, ok: true} after the breakpoint was disabled.",
    "dbg.bpt_cond": "Object {ea, condition, ok: true} after the condition was updated or cleared.",
    "dbg.event_last": "Object {event}; event is the most recent debugger event snapshot or null.",
    "dbg.load": "Object {loaded, name, remote} after the debugger backend was loaded.",
    "dbg.select_thread": "Object {tid, ok: true} after the current thread changed.",
    "dbg.suspend_thread": "Object {tid, ok: true} after the thread was suspended.",
    "dbg.resume_thread": "Object {tid, ok: true} after the thread was resumed.",
}

JOB_RESULT_DESCRIPTIONS = {
    "dbg.start": "process_start event; data includes pid, tid, ea, name, base and size.",
    "dbg.attach": "process_attach event; data includes pid, tid, ea, name, base and size.",
    "dbg.continue": "The next stop event (breakpoint, exception, step, run_to, suspend or process_exit).",
    "dbg.suspend": "suspend event, or process_exit if the process exits first.",
    "dbg.detach": "process_detach or process_exit event.",
    "dbg.exit": "process_exit or process_detach event.",
    "dbg.step_into": "step_into, breakpoint, exception, suspend or process_exit event.",
    "dbg.step_over": "step_over, breakpoint, exception, suspend or process_exit event.",
    "dbg.step_until_ret": "step_until_ret, breakpoint, exception, suspend or process_exit event.",
    "dbg.run_to": "run_to or another stop event.",
    "dbg.wait": "The next configured stop event.",
}

ERROR_CATALOG = {
    INVALID_PARAMS: {
        "name": "INVALID_PARAMS",
        "message": "Invalid or missing parameters.",
        "description": "Check data.field and the method parameter schema.",
    },
    INTERNAL_ERROR: {
        "name": "INTERNAL_ERROR",
        "message": "Unhandled server-side error.",
        "description": "Inspect the IDA Output window and IDASRV_DEBUG logs.",
    },
    METHOD_NOT_FOUND: {
        "name": "METHOD_NOT_FOUND",
        "message": "Unknown RPC method.",
        "description": "Call system.help to list the currently registered methods.",
    },
    DEBUGGER_NOT_LOADED: {
        "name": "DEBUGGER_NOT_LOADED",
        "message": "No debugger backend is loaded or queryable.",
        "description": "Call dbg.load, dbg.start or dbg.attach first.",
    },
    PROCESS_NOT_SUSPENDED: {
        "name": "PROCESS_NOT_SUSPENDED",
        "message": "The process must be suspended.",
        "description": "Call dbg.suspend and wait for the suspend event before retrying.",
    },
    DEBUGGER_BUSY: {
        "name": "DEBUGGER_BUSY",
        "message": "Another debugger command is active or a job queue is full.",
        "description": "Wait for the active job to finish or cancel it before retrying.",
    },
    TIMEOUT: {
        "name": "TIMEOUT",
        "message": "The expected debugger event did not arrive before the deadline.",
        "description": "The debuggee may still be running; query dbg.status and decide whether to suspend it.",
    },
    REQUEST_REJECTED: {
        "name": "REQUEST_REJECTED",
        "message": "IDA rejected the debugger request or the runtime operation failed.",
        "description": "Inspect data for the rejected command, address or result.",
    },
    JOB_NOT_FOUND: {
        "name": "JOB_NOT_FOUND",
        "message": "No job exists for the supplied job_id.",
        "description": "Use jobs.list to obtain a current job ticket.",
    },
    JOB_NOT_FINISHED: {
        "name": "JOB_NOT_FINISHED",
        "message": "The job has not reached a terminal state.",
        "description": "Use jobs.wait or jobs.status before jobs.result.",
    },
    JOB_CANCELLED: {
        "name": "JOB_CANCELLED",
        "message": "The job was cancelled.",
        "description": "Submit the operation again if it is still needed.",
    },
    SHUTTING_DOWN: {
        "name": "SHUTTING_DOWN",
        "message": "The service is shutting down.",
        "description": "Resolve the current IDA endpoint before submitting another job.",
    },
}

EXTRA_ERRORS = {
    "system.method_help": (METHOD_NOT_FOUND,),
    "idb.decompile": (REQUEST_REJECTED,),
    "dbg.regs": (PROCESS_NOT_SUSPENDED,),
    "dbg.reg_set": (PROCESS_NOT_SUSPENDED,),
    "dbg.stack": (PROCESS_NOT_SUSPENDED,),
    "dbg.mem_read": (PROCESS_NOT_SUSPENDED,),
    "dbg.mem_write": (PROCESS_NOT_SUSPENDED,),
    "dbg.select_thread": (PROCESS_NOT_SUSPENDED,),
    "dbg.suspend_thread": (PROCESS_NOT_SUSPENDED,),
    "dbg.resume_thread": (PROCESS_NOT_SUSPENDED,),
    "jobs.status": (JOB_NOT_FOUND,),
    "jobs.result": (JOB_NOT_FOUND, JOB_NOT_FINISHED, JOB_CANCELLED, TIMEOUT),
    "jobs.wait": (JOB_NOT_FOUND,),
    "jobs.cancel": (JOB_NOT_FOUND,),
}


def _type_name(value: Any) -> str:
    if value is None:
        return "any"
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return " | ".join(str(item) for item in value)
    return str(value)


def _parameter_items(spec: MethodSpec) -> list[dict[str, Any]]:
    schema = spec.parameter_schema()
    properties = schema.get("properties", {})
    if not isinstance(properties, Mapping):
        return []
    required = set(schema.get("required", []))
    items: list[dict[str, Any]] = []
    for name, prop in properties.items():
        if not isinstance(prop, Mapping):
            prop = {}
        item: dict[str, Any] = {
            "name": name,
            "required": name in required,
            "optional": name not in required,
            "type": _type_name(prop.get("type")),
        }
        description = prop.get("description") or PARAMETER_DESCRIPTIONS.get(name)
        if description:
            item["description"] = description
        if "default" in prop:
            item["default"] = prop["default"]
        if "enum" in prop:
            item["enum"] = list(prop["enum"])
        if "minimum" in prop:
            item["minimum"] = prop["minimum"]
        if "maximum" in prop:
            item["maximum"] = prop["maximum"]
        if "pattern" in prop:
            item["pattern"] = prop["pattern"]
        if "items" in prop:
            item["items"] = prop["items"]
        items.append(item)
    return items


def _parameter_names(items: Iterable[dict[str, Any]], *, optional: bool) -> list[str]:
    return [str(item["name"]) for item in items if bool(item["optional"]) is optional]


def _result_doc(spec: MethodSpec) -> dict[str, Any]:
    if spec.kind == "job":
        return {
            "type": "job",
            "description": (
                "Job snapshot with job_id, instance_id, method, state, timestamps, "
                "progress, result, error and cancel_requested. Poll jobs.status, "
                "call jobs.wait to block, and call jobs.result for the final value. "
                "With wait=true this call returns the same snapshot plus wait_timed_out."
            ),
            "job_result": JOB_RESULT_DESCRIPTIONS.get(
                spec.name,
                "The event or value produced when the asynchronous operation completes.",
            ),
            "result_method": "jobs.result",
        }
    if spec.returns is not None:
        if isinstance(spec.returns, Mapping):
            return dict(spec.returns)
        return {"description": str(spec.returns)}
    return {
        "description": RESULT_DESCRIPTIONS.get(
            spec.name,
            spec.description or spec.summary,
        )
    }


def _error_codes(spec: MethodSpec) -> list[int]:
    codes = {INVALID_PARAMS, INTERNAL_ERROR}
    if spec.group == "dbg":
        codes.update({DEBUGGER_NOT_LOADED, REQUEST_REJECTED})
        if spec.kind == "job":
            codes.update({DEBUGGER_BUSY, TIMEOUT})
    if spec.kind == "job" or spec.supports_defer:
        codes.add(SHUTTING_DOWN)
    if spec.supports_defer:
        codes.add(DEBUGGER_BUSY)
    codes.update(EXTRA_ERRORS.get(spec.name, ()))
    codes.update(spec.errors)
    return sorted(codes)


def _errors_doc(spec: MethodSpec) -> list[dict[str, Any]]:
    rows = []
    for code in _error_codes(spec):
        info = ERROR_CATALOG.get(
            code,
            {"name": "RPC_ERROR_%d" % code, "message": "RPC error.", "description": ""},
        )
        rows.append({"code": code, **info})
    return rows


def build_catalogue(
    specs: Iterable[MethodSpec],
    instance_id: str,
    *,
    group: str | None = None,
    kind: str | None = None,
    name_regex: re.Pattern[str] | None = None,
) -> dict[str, Any]:
    if group is not None and group not in GROUP_DESCRIPTIONS:
        raise invalid_params(
            "unknown group; expected one of %s" % ", ".join(sorted(GROUP_DESCRIPTIONS)),
            "group",
        )
    if kind is not None and kind not in {"sync", "job"}:
        raise invalid_params("kind must be sync or job", "kind")

    selected = [
        spec
        for spec in sorted(specs, key=lambda item: item.name)
        if (group is None or spec.group == group) and (kind is None or spec.kind == kind)
        if name_regex is None or name_regex.search(spec.name)
    ]
    grouped: dict[str, list[dict[str, Any]]] = {}
    methods: list[dict[str, Any]] = []
    for spec in selected:
        items = _parameter_items(spec)
        entry = {
            "name": spec.name,
            "group": spec.group,
            "summary": spec.description or spec.summary,
            "kind": spec.kind,
            "supports_defer": spec.supports_defer,
            "required_params": _parameter_names(items, optional=False),
            "optional_params": _parameter_names(items, optional=True),
        }
        grouped.setdefault(spec.group, []).append(entry)
        methods.append(entry)

    groups = [
        {
            "name": name,
            "description": GROUP_DESCRIPTIONS.get(name, ""),
            "count": len(rows),
            "methods": rows,
        }
        for name, rows in sorted(grouped.items())
    ]
    return {
        "instance_id": instance_id,
        "count": len(methods),
        "usage": {
            "catalogue": "system.help",
            "method_details": "system.method_help {\"name\": \"dbg.status\"}",
            "raw_discovery": "system.methods",
            "job_status": "jobs.status {\"job_id\": \"...\"}",
            "job_result": "jobs.result {\"job_id\": \"...\"}",
        },
        "conventions": [
            "All calls use JSON-RPC 2.0; params must be an object.",
            "Addresses accept integers or hexadecimal strings such as 0x401000.",
            "List methods accept *_regex filters using Python re.search, case-insensitive by default.",
            "Filtering happens before pagination; total/count describe the filtered result.",
            "kind=job methods return a job ticket; use jobs.status, jobs.wait and jobs.result.",
            "Methods with supports_defer=true read when their queued job runs if defer=true.",
            "Errors are JSON-RPC error objects with code, message and optional data.",
        ],
        "groups": groups,
        "methods": methods,
    }


def build_method_help(spec: MethodSpec, instance_id: str) -> dict[str, Any]:
    items = _parameter_items(spec)
    schema = spec.parameter_schema()
    payload: dict[str, Any] = {
        "instance_id": instance_id,
        "name": spec.name,
        "group": spec.group,
        "group_description": GROUP_DESCRIPTIONS.get(spec.group, ""),
        "summary": spec.summary,
        "description": spec.description or spec.summary,
        "kind": spec.kind,
        "supports_defer": spec.supports_defer,
        "parameters": {
            "required": _parameter_names(items, optional=False),
            "optional": _parameter_names(items, optional=True),
            "items": items,
            "schema": dict(schema),
        },
        "returns": _result_doc(spec),
        "errors": _errors_doc(spec),
    }
    conditional = schema.get("oneOf") or schema.get("anyOf")
    if conditional:
        payload["parameters"]["conditional"] = conditional
    if spec.kind == "job":
        payload["job"] = {
            "non_blocking": "By default the call returns a job ticket immediately.",
            "blocking": "Set wait=true to block in the same call; wait_timeout_ms controls the deadline.",
            "poll": "jobs.status {\"job_id\": \"...\"}",
            "wait": "jobs.wait {\"job_id\": \"...\", \"timeout_ms\": 30000}",
            "result": "jobs.result {\"job_id\": \"...\"}",
        }
    if spec.supports_defer:
        payload["deferred"] = {
            "description": (
                "Send defer=true to receive a job ticket. The result is computed when the queued read runs. "
                "Fetch it with jobs.result once the ticket succeeds. The result has the usual return shape."
            ),
            "poll": "jobs.status",
            "wait": "jobs.wait",
            "result_method": "jobs.result",
        }
    return payload
