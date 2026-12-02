"""Headless probe for session and database identity fields in IDA Pro 9.2."""

import os
import socket
import sys
import time

import ida_ida
import ida_kernwin
import ida_loader
import ida_nalt
import ida_pro


def show(name, fn):
    try:
        print("INFOPROBE %s: %r" % (name, fn()))
    except Exception as exc:
        print("INFOPROBE %s: ERROR %s: %s" % (name, type(exc).__name__, exc))


show("pid", os.getpid)
show("hostname", socket.gethostname)
show("pid_namespace", lambda: os.readlink("/proc/self/ns/pid"))
show("started_at", lambda: time.time())
show("python", lambda: sys.version.replace("\n", " "))
show("kernel", ida_kernwin.get_kernel_version)
show("dbctx_id", ida_ida.get_dbctx_id)
show("dbctx_qty", ida_ida.get_dbctx_qty)
show("idb_path", lambda: ida_loader.get_path(ida_loader.PATH_TYPE_IDB))
show("id0_path", lambda: ida_loader.get_path(ida_loader.PATH_TYPE_ID0))
show("input_path", ida_nalt.get_input_file_path)
show("root_filename", ida_nalt.get_root_filename)
show("file_type_name", ida_loader.get_file_type_name)
show("inf_version", ida_ida.inf_get_version)
show("inf_procname", ida_ida.inf_get_procname)
show("inf_filetype", ida_ida.inf_get_filetype)
show("inf_ostype", ida_ida.inf_get_ostype)
show("inf_apptype", ida_ida.inf_get_apptype)
show("inf_start_ea", ida_ida.inf_get_start_ea)
show("inf_main", ida_ida.inf_get_main)
show("inf_min_ea", ida_ida.inf_get_min_ea)
show("inf_max_ea", ida_ida.inf_get_max_ea)
show("inf_abibits", ida_ida.inf_get_abibits)

ida_pro.qexit(0)
