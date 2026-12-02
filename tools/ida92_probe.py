"""Headless probe for the local IDA Pro 9.2 IDAPython environment."""

import sys

import ida_dbg
import ida_idaapi
import ida_idd
import ida_kernwin
import ida_pro


def show(name, fn):
    try:
        print("PROBE %s: %r" % (name, fn()))
    except Exception as exc:
        print("PROBE %s: ERROR %s: %s" % (name, type(exc).__name__, exc))


print("PROBE python: %s" % sys.version.replace("\n", " "))
show("kernel", ida_kernwin.get_kernel_version)
show("is_main_thread", ida_pro.is_main_thread)
show("dbg_loaded", ida_dbg.dbg_is_loaded)
show("process_state", ida_dbg.get_process_state)
show("bpt_qty", ida_dbg.get_bpt_qty)
show("thread_qty", ida_dbg.get_thread_qty)
show("ip_val", ida_dbg.get_ip_val)
show("registers", ida_idd.dbg_get_registers)
show("meminfo", ida_idd.dbg_get_memory_info)
show("execute_sync", lambda: hasattr(ida_kernwin, "execute_sync"))
show("notify_when", lambda: hasattr(ida_idaapi, "notify_when"))

ida_pro.qexit(0)
