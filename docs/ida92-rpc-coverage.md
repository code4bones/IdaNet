# IDA Pro 9.2 IDAPython RPC coverage

This document is the implementation contract for the local-only `idasrv` bridge. It
tracks the IDAPython surfaces exposed through JSON-RPC. Method names are grouped by
the owning API namespace. Every list result supports case-insensitive `re.search`
filters before pagination.

The registry exposes 148 RPC methods.

## Database and symbols

| capability | RPC method | IDAPython API | implementation file | test | status |
| --- | --- | --- | --- | --- | --- |
| database summary | `idb.info` | `ida_funcs`, `ida_segment`, `ida_nalt`, `ida_strlist` | `idasrv/api/idb/info.py` | `tests/test_help.py` | implemented |
| function list | `idb.functions` | `ida_funcs.get_func_qty/getn_func/get_func_name` | `idasrv/api/idb/functions.py` | `tests/test_help.py` | implemented |
| segment list | `idb.segments` | `ida_segment.get_segm_qty/getnseg` | `idasrv/api/idb/segments.py` | `tests/test_help.py` | implemented |
| import list | `idb.imports` | `ida_nalt` import APIs | `idasrv/api/idb/imports.py` | `tests/test_help.py` | implemented |
| string list | `idb.strings` | `idautils.Strings` | `idasrv/api/idb/strings.py` | `tests/test_help.py` | implemented |
| disassembly | `idb.disasm` | `ida_lines.generate_disasm_line`, `ida_bytes.get_item_size` | `idasrv/api/idb/disasm.py` | `tests/test_help.py` | implemented |
| decompile text | `idb.decompile` | `ida_hexrays.decompile` | `idasrv/api/idb/decompile.py` | `tests/test_help.py` | implemented |
| xref list | `idb.xrefs` | `ida_xref.xrefblk_t` | `idasrv/api/idb/xrefs.py` | `tests/test_help.py` | implemented |
| get name | `idb.name_get` | `ida_name.get_name/get_short_name/get_long_name/get_ea_name` | `idasrv/api/idb/name_get.py` | `tests/test_idb_extended.py` | implemented |
| set name | `idb.name_set` | `ida_name.set_name` | `idasrv/api/idb/name_set.py` | `tests/test_idb_extended.py` | implemented |
| force name | `idb.name_force` | `ida_name.force_name` | `idasrv/api/idb/name_force.py` | `tests/test_idb_extended.py` | implemented |
| demangle name | `idb.name_demangle` | `ida_name.demangle_name` | `idasrv/api/idb/name_demangle.py` | `tests/test_idb_extended.py` | implemented |
| get item comment | `idb.comment_get` | `ida_bytes.get_cmt` | `idasrv/api/idb/comment_get.py` | `tests/test_idb_extended.py` | implemented |
| set item comment | `idb.comment_set` | `ida_bytes.set_cmt` | `idasrv/api/idb/comment_set.py` | `tests/test_idb_extended.py` | implemented |
| get function comment | `idb.comment_func_get` | `ida_funcs.get_func_cmt` | `idasrv/api/idb/comment_func_get.py` | `tests/test_idb_extended.py` | implemented |
| set function comment | `idb.comment_func_set` | `ida_funcs.set_func_cmt` | `idasrv/api/idb/comment_func_set.py` | `tests/test_idb_extended.py` | implemented |
| get extra comment | `idb.comment_extra_get` | `ida_lines.get_extra_cmt` | `idasrv/api/idb/comment_extra_get.py` | `tests/test_idb_extended.py` | implemented |
| set extra comment | `idb.comment_extra_set` | `ida_lines.update_extra_cmt` | `idasrv/api/idb/comment_extra_set.py` | `tests/test_idb_extended.py` | implemented |
| delete extra comment | `idb.comment_extra_del` | `ida_lines.del_extra_cmt` | `idasrv/api/idb/comment_extra_del.py` | `tests/test_idb_extended.py` | implemented |
| read bytes | `idb.bytes_read` | `ida_bytes.get_bytes` | `idasrv/api/idb/bytes_read.py` | `tests/test_idb_extended.py` | implemented |
| write bytes | `idb.bytes_write` | `ida_bytes.put_bytes` | `idasrv/api/idb/bytes_write.py` | `tests/test_idb_extended.py` | implemented |
| patch bytes | `idb.bytes_patch` | `ida_bytes.patch_bytes/patch_byte` | `idasrv/api/idb/bytes_patch.py` | `tests/test_idb_extended.py` | implemented |
| revert patched bytes | `idb.bytes_revert` | `ida_bytes.revert_byte` | `idasrv/api/idb/bytes_revert.py` | `tests/test_idb_extended.py` | implemented |
| original bytes | `idb.bytes_original` | `ida_bytes.get_original_byte/word/dword/qword` | `idasrv/api/idb/bytes_original.py` | `tests/test_idb_extended.py` | implemented |
| item metadata | `idb.item_info` | `ida_bytes.get_item_size/get_flags/is_*` | `idasrv/api/idb/item_info.py` | `tests/test_idb_extended.py` | implemented |
| make code | `idb.item_make_code` | `ida_ua.create_insn` | `idasrv/api/idb/item_make_code.py` | `tests/test_idb_extended.py` | implemented |
| make data | `idb.item_make_data` | `ida_bytes.create_*` | `idasrv/api/idb/item_make_data.py` | `tests/test_idb_extended.py` | implemented |
| make string literal | `idb.item_make_string` | `ida_bytes.create_strlit` | `idasrv/api/idb/item_make_string.py` | `tests/test_idb_extended.py` | implemented |
| undefine item | `idb.item_undefine` | `ida_bytes.del_items` | `idasrv/api/idb/item_undefine.py` | `tests/test_idb_extended.py` | implemented |
| byte pattern search | `idb.search_bytes` | `ida_bytes.find_bytes` | `idasrv/api/idb/search_bytes.py` | `tests/test_idb_extended.py` | implemented |
| string search | `idb.search_string` | `ida_bytes.find_string` | `idasrv/api/idb/search_string.py` | `tests/test_idb_extended.py` | implemented |
| immediate search | `idb.search_imm` | `ida_search.find_imm` | `idasrv/api/idb/search_imm.py` | `tests/test_idb_extended.py` | implemented |
| text search | `idb.search_text` | `ida_search.find_text` | `idasrv/api/idb/search_text.py` | `tests/test_idb_extended.py` | implemented |
| name search | `idb.search_name` | `idautils.Names` | `idasrv/api/idb/search_name.py` | `tests/test_idb_extended.py` | implemented |
| entry list | `idb.entries` | `ida_entry` / `idautils.Entries` | `idasrv/api/idb/entries.py` | `tests/test_idb_extended.py` | implemented |
| add entry | `idb.entry_add` | `ida_entry.add_entry` | `idasrv/api/idb/entry_add.py` | `tests/test_idb_extended.py` | implemented |
| rename entry | `idb.entry_rename` | `ida_entry.rename_entry` | `idasrv/api/idb/entry_rename.py` | `tests/test_idb_extended.py` | implemented |
| set entry forwarder | `idb.entry_forwarder_set` | `ida_entry.set_entry_forwarder` | `idasrv/api/idb/entry_forwarder_set.py` | `tests/test_idb_extended.py` | implemented |
| function details | `idb.function_get` | `ida_funcs.get_func` | `idasrv/api/idb/function_get.py` | `tests/test_idb_extended.py` | implemented |
| add function | `idb.function_add` | `ida_funcs.add_func` | `idasrv/api/idb/function_add.py` | `tests/test_idb_extended.py` | implemented |
| delete function | `idb.function_delete` | `ida_funcs.del_func` | `idasrv/api/idb/function_delete.py` | `tests/test_idb_extended.py` | implemented |
| rename function | `idb.function_rename` | `ida_name.set_name` | `idasrv/api/idb/function_rename.py` | `tests/test_idb_extended.py` | implemented |
| set function bounds | `idb.function_bounds_set` | `ida_funcs.set_func_start/set_func_end` | `idasrv/api/idb/function_bounds_set.py` | `tests/test_idb_extended.py` | implemented |
| get/set function flags | `idb.function_flags` | `ida_funcs.func_t.flags/update_func` | `idasrv/api/idb/function_flags.py` | `tests/test_idb_extended.py` | implemented |
| function chunks | `idb.function_chunks` | `ida_funcs.func_tail_iterator_t` | `idasrv/api/idb/function_chunks.py` | `tests/test_idb_extended.py` | implemented |
| get/resize function frame | `idb.function_frame` | `ida_frame.*` | `idasrv/api/idb/function_frame.py` | `tests/test_idb_extended.py` | implemented |
| apply function type | `idb.function_type_apply` | `ida_typeinf.tinfo_t.parse/apply_tinfo` | `idasrv/api/idb/function_type_apply.py` | `tests/test_idb_extended.py` | implemented |
| add segment | `idb.segment_add` | `ida_segment.add_segm` | `idasrv/api/idb/segment_add.py` | `tests/test_idb_extended.py` | implemented |
| delete segment | `idb.segment_delete` | `ida_segment.del_segm` | `idasrv/api/idb/segment_delete.py` | `tests/test_idb_extended.py` | implemented |
| update segment | `idb.segment_update` | `ida_segment.set_segm_*` | `idasrv/api/idb/segment_update.py` | `tests/test_idb_extended.py` | implemented |
| add xref | `idb.xref_add` | `ida_xref.add_cref/add_dref` | `idasrv/api/idb/xref_add.py` | `tests/test_idb_extended.py` | implemented |
| delete xref | `idb.xref_delete` | `ida_xref.del_cref/del_dref` | `idasrv/api/idb/xref_delete.py` | `tests/test_idb_extended.py` | implemented |

## Types and prototypes

| capability | RPC method | IDAPython API | implementation file | test | status |
| --- | --- | --- | --- | --- | --- |
| list named types | `types.list` | `til_t.type_names/get_named_type` | `idasrv/api/types/list.py` | `tests/test_types.py` | implemented |
| get type | `types.get` | `til_t.get_named_type/get_numbered_type` | `idasrv/api/types/get.py` | `tests/test_types.py` | implemented |
| declare types | `types.declare` | `ida_typeinf.parse_decls` | `idasrv/api/types/declare.py` | `tests/test_types.py` | implemented |
| apply type | `types.apply` | `tinfo_t.parse/get_named_type + apply_tinfo` | `idasrv/api/types/apply.py` | `tests/test_types.py` | implemented |
| delete type | `types.delete` | `del_named_type` | `idasrv/api/types/delete.py` | `tests/test_types.py` | implemented |
| create typedef | `types.typedef` | `parse_decls` / type declaration parser | `idasrv/api/types/typedef.py` | `tests/test_types.py` | implemented |
| add struct member | `types.member_add` | `tinfo_t.add_udm` | `idasrv/api/types/member_add.py` | `tests/test_types.py` | implemented |
| update struct member | `types.member_update` | `tinfo_t.get_udm/rename_udm/set_udm_*` | `idasrv/api/types/member_update.py` | `tests/test_types.py` | implemented |
| delete struct member | `types.member_delete` | `tinfo_t.del_udm` | `idasrv/api/types/member_delete.py` | `tests/test_types.py` | implemented |
| create enum | `types.enum_create` | `tinfo_t.create_enum/set_named_type` | `idasrv/api/types/enum_create.py` | `tests/test_types.py` | implemented |
| add enum member | `types.enum_member_add` | `tinfo_t.add_edm` | `idasrv/api/types/enum_member_add.py` | `tests/test_types.py` | implemented |
| update enum member | `types.enum_member_update` | `tinfo_t.rename_edm/set_edm_cmt/edit_edm` | `idasrv/api/types/enum_member_update.py` | `tests/test_types.py` | implemented |
| delete enum member | `types.enum_member_delete` | `tinfo_t.del_edm` | `idasrv/api/types/enum_member_delete.py` | `tests/test_types.py` | implemented |
| enum options | `types.enum_options` | `tinfo_t.set_enum_width/sign/is_bitmask/radix` | `idasrv/api/types/enum_options.py` | `tests/test_types.py` | implemented |
| get prototype | `types.prototype_get` | `ida_nalt.get_tinfo` + `get_func_details` | `idasrv/api/types/prototype_get.py` | `tests/test_types.py` | implemented |
| set prototype | `types.prototype_set` | `tinfo_t.parse/set_func_cc` + `apply_tinfo` | `idasrv/api/types/prototype_set.py` | `tests/test_types.py` | implemented |
| add argument | `types.arg_add` | `tinfo_t.add_funcarg` | `idasrv/api/types/arg_add.py` | `tests/test_types.py` | implemented |
| update argument | `types.arg_update` | `rename_funcarg/set_funcarg_type` | `idasrv/api/types/arg_update.py` | `tests/test_types.py` | implemented |
| delete argument | `types.arg_delete` | `tinfo_t.del_funcarg` | `idasrv/api/types/arg_delete.py` | `tests/test_types.py` | implemented |
| list loaded TILs | `types.til_list` | `get_idati`, `til_t.base` | `idasrv/api/types/til_list.py` | `tests/test_types.py` | implemented |
| add TIL | `types.til_add` | `add_til` | `idasrv/api/types/til_add.py` | `tests/test_types.py` | implemented |
| delete TIL | `types.til_delete` | `del_til` | `idasrv/api/types/til_delete.py` | `tests/test_types.py` | implemented |
| load TIL | `types.til_load` | `load_til` | `idasrv/api/types/til_load.py` | `tests/test_types.py` | implemented |
| store TIL | `types.til_store` | `compact_til/store_til` | `idasrv/api/types/til_store.py` | `tests/test_types.py` | implemented |
| get type at address | `types.get_at` | `ida_nalt.get_tinfo` | `idasrv/api/types/get_at.py` | `tests/test_types.py` | implemented |
| set type at address | `types.set_at` | `ida_nalt.set_tinfo` | `idasrv/api/types/set_at.py` | `tests/test_types.py` | implemented |

## Hex-Rays

| capability | RPC method | IDAPython API | implementation file | test | status |
| --- | --- | --- | --- | --- | --- |
| plugin status | `hexrays.status` | `init_hexrays_plugin/get_hexrays_version` | `idasrv/api/hexrays/status.py` | `tests/test_hexrays.py` | implemented |
| decompilation metadata | `hexrays.decompile_info` | `decompile_func`, `cfunc_t` metadata | `idasrv/api/hexrays/decompile_info.py` | `tests/test_hexrays.py` | implemented |
| list local variables | `hexrays.lvars` | `cfunc_t.get_lvars` | `idasrv/api/hexrays/lvars.py` | `tests/test_hexrays.py` | implemented |
| rename local variable | `hexrays.lvar_rename` | `rename_lvar/modify_user_lvar_info` | `idasrv/api/hexrays/lvar_rename.py` | `tests/test_hexrays.py` | implemented |
| set local variable type | `hexrays.lvar_type_set` | `modify_user_lvar_info(MLI_TYPE)` | `idasrv/api/hexrays/lvar_type_set.py` | `tests/test_hexrays.py` | implemented |
| set local variable comment | `hexrays.lvar_comment_set` | `modify_user_lvar_info(MLI_CMT)` | `idasrv/api/hexrays/lvar_comment_set.py` | `tests/test_hexrays.py` | implemented |
| get pseudocode comment | `hexrays.comment_get` | `cfunc_t.get_user_cmt` | `idasrv/api/hexrays/comment_get.py` | `tests/test_hexrays.py` | implemented |
| set pseudocode comment | `hexrays.comment_set` | `cfunc_t.set_user_cmt/save_user_cmts` | `idasrv/api/hexrays/comment_set.py` | `tests/test_hexrays.py` | implemented |
| cache probe | `hexrays.cache_has` | `has_cached_cfunc` | `idasrv/api/hexrays/cache_has.py` | `tests/test_hexrays.py` | implemented |
| invalidate function cache | `hexrays.cache_invalidate` | `mark_cfunc_dirty` | `idasrv/api/hexrays/cache_invalidate.py` | `tests/test_hexrays.py` | implemented |
| clear cache | `hexrays.cache_clear` | `clear_cached_cfuncs` | `idasrv/api/hexrays/cache_clear.py` | `tests/test_hexrays.py` | implemented |
| ctree serialization | `hexrays.ctree` | `cfunc_t.body`, `cinsn_t`, `cexpr_t` | `idasrv/api/hexrays/ctree.py` | `tests/test_hexrays.py` | implemented |
| microcode serialization | `hexrays.microcode` | `gen_microcode`, `mba_t`, `mblock_t`, `minsn_t`, `mop_t` | `idasrv/api/hexrays/microcode.py` | `tests/test_hexrays.py` | implemented |

## Analysis and database lifecycle

| capability | RPC method | IDAPython API | implementation file | test | status |
| --- | --- | --- | --- | --- | --- |
| save database | `analysis.save` | `ida_loader.save_database` | `idasrv/api/analysis/save.py` | `tests/test_analysis.py` | implemented |
| reload input | `analysis.reload` | `ida_loader.reload_file` | `idasrv/api/analysis/reload.py` | `tests/test_analysis.py` | implemented |
| flush buffers | `analysis.flush` | `ida_loader.flush_buffers` | `idasrv/api/analysis/flush.py` | `tests/test_analysis.py` | implemented |
| undo | `analysis.undo` | `ida_undo.perform_undo` | `idasrv/api/analysis/undo.py` | `tests/test_analysis.py` | implemented |
| redo | `analysis.redo` | `ida_undo.perform_redo` | `idasrv/api/analysis/redo.py` | `tests/test_analysis.py` | implemented |
| create undo point | `analysis.undo_point` | `ida_undo.create_undo_point` | `idasrv/api/analysis/undo_point.py` | `tests/test_analysis.py` | implemented |
| wait for queues | `analysis.auto_wait` | `ida_auto.auto_wait` | `idasrv/api/analysis/auto_wait.py` | `tests/test_analysis.py` | implemented |
| wait for range | `analysis.auto_wait_range` | `ida_auto.auto_wait_range` | `idasrv/api/analysis/auto_wait_range.py` | `tests/test_analysis.py` | implemented |
| plan and wait range | `analysis.plan_and_wait` | `ida_auto.plan_and_wait` | `idasrv/api/analysis/plan_and_wait.py` | `tests/test_analysis.py` | implemented |
| database busy | `analysis.busy` | `ida_ida.is_database_busy` | `idasrv/api/analysis/busy.py` | `tests/test_analysis.py` | implemented |
| get database flag | `analysis.db_flag_get` | `ida_loader.is_database_flag` | `idasrv/api/analysis/db_flag_get.py` | `tests/test_analysis.py` | implemented |
| set database flag | `analysis.db_flag_set` | `ida_loader.set_database_flag/clr_database_flag` | `idasrv/api/analysis/db_flag_set.py` | `tests/test_analysis.py` | implemented |
| reanalyze function | `analysis.function_reanalyze` | `ida_funcs.reanalyze_function` | `idasrv/api/analysis/function_reanalyze.py` | `tests/test_analysis.py` | implemented |

## Existing control plane

| capability | RPC method | implementation file | status |
| --- | --- | --- | --- |
| service help | `system.help` | `idasrv/api/system/help.py` | implemented |
| method help | `system.method_help` | `idasrv/api/system/method_help.py` | implemented |
| raw method list | `system.methods` | `idasrv/api/system/methods.py` | implemented |
| discovery alias | `rpc.discover` | `idasrv/api/system/discover.py` | implemented |
| service status | `system.status` | `idasrv/api/system/status.py` | implemented |
| shutdown | `system.shutdown` | `idasrv/api/system/shutdown.py` | implemented |
| jobs list | `jobs.list` | `idasrv/api/jobs/list.py` | implemented |
| jobs status | `jobs.status` | `idasrv/api/jobs/status.py` | implemented |
| jobs result | `jobs.result` | `idasrv/api/jobs/result.py` | implemented |
| jobs wait | `jobs.wait` | `idasrv/api/jobs/wait.py` | implemented |
| jobs cancel | `jobs.cancel` | `idasrv/api/jobs/cancel.py` | implemented |
| arbitrary Python | `script.exec` | `idasrv/api/script/exec_.py` | implemented |

## Debugger

| capability | RPC method | implementation file | status |
| --- | --- | --- | --- |
| Attach to a running process, returning a job that completes on process_attach | `dbg.attach` | `idasrv/api/dbg/attach.py` | implemented |
| Add a software or hardware breakpoint at an address | `dbg.bpt_add` | `idasrv/api/dbg/bpt_add.py` | implemented |
| Set or clear a breakpoint condition | `dbg.bpt_cond` | `idasrv/api/dbg/bpt_cond.py` | implemented |
| Delete a breakpoint at an address | `dbg.bpt_del` | `idasrv/api/dbg/bpt_del.py` | implemented |
| Disable a breakpoint at an address | `dbg.bpt_disable` | `idasrv/api/dbg/bpt_disable.py` | implemented |
| Enable a breakpoint at an address | `dbg.bpt_enable` | `idasrv/api/dbg/bpt_enable.py` | implemented |
| List breakpoints with optional regex filters on address or condition | `dbg.bpt_list` | `idasrv/api/dbg/bpt_list.py` | implemented |
| Continue execution, returning a job that completes on the next stop event | `dbg.continue` | `idasrv/api/dbg/continue_.py` | implemented |
| Detach from the debuggee and complete on process_detach | `dbg.detach` | `idasrv/api/dbg/detach.py` | implemented |
| Return the most recent debugger event captured by DBG_Hooks | `dbg.event_last` | `idasrv/api/dbg/event_last.py` | implemented |
| Terminate the debugged process and complete on process_exit | `dbg.exit` | `idasrv/api/dbg/exit_.py` | implemented |
| Load an IDA debugger backend such as linux or gdb | `dbg.load` | `idasrv/api/dbg/load.py` | implemented |
| List debuggee memory ranges with optional regex filters on name, class or address | `dbg.mem_map` | `idasrv/api/dbg/mem_map.py` | implemented |
| Read up to 16 MiB of debuggee memory and return base64 data | `dbg.mem_read` | `idasrv/api/dbg/mem_read.py` | implemented |
| Write up to 16 MiB to debuggee memory using base64 or hexadecimal input | `dbg.mem_write` | `idasrv/api/dbg/mem_write.py` | implemented |
| List loaded modules with base, size and rebase address, with regex filters | `dbg.modules` | `idasrv/api/dbg/modules.py` | implemented |
| Take a snapshot of OS processes for attach, with optional regex name filtering | `dbg.processes` | `idasrv/api/dbg/processes.py` | implemented |
| Set a register value on the current or a specified thread | `dbg.reg_set` | `idasrv/api/dbg/reg_set.py` | implemented |
| Read register values with exact or regex name filtering | `dbg.regs` | `idasrv/api/dbg/regs.py` | implemented |
| Resume one debuggee thread | `dbg.resume_thread` | `idasrv/api/dbg/resume_thread.py` | implemented |
| Run to an address and complete on a run_to or stop event | `dbg.run_to` | `idasrv/api/dbg/run_to.py` | implemented |
| Select the current debuggee thread | `dbg.select_thread` | `idasrv/api/dbg/select_thread.py` | implemented |
| Collect a call stack trace with an optional regex filter on frame addresses | `dbg.stack` | `idasrv/api/dbg/stack.py` | implemented |
| Start a debuggee, returning a job that completes on process_start | `dbg.start` | `idasrv/api/dbg/start.py` | implemented |
| Return debugger loaded state, process state, current thread and IP | `dbg.status` | `idasrv/api/dbg/status.py` | implemented |
| Step into one instruction and wait for the resulting stop event | `dbg.step_into` | `idasrv/api/dbg/step_into.py` | implemented |
| Step over one instruction and wait for the resulting stop event | `dbg.step_over` | `idasrv/api/dbg/step_over.py` | implemented |
| Step out of the current function and wait for the resulting stop event | `dbg.step_until_ret` | `idasrv/api/dbg/step_until_ret.py` | implemented |
| Suspend the debuggee and complete on the suspend event | `dbg.suspend` | `idasrv/api/dbg/suspend.py` | implemented |
| Suspend one debuggee thread | `dbg.suspend_thread` | `idasrv/api/dbg/suspend_thread.py` | implemented |
| List debuggee threads and the current thread, with optional regex name filtering | `dbg.threads` | `idasrv/api/dbg/threads.py` | implemented |
| Wait for the next stop event without issuing an execution command | `dbg.wait` | `idasrv/api/dbg/wait.py` | implemented |
