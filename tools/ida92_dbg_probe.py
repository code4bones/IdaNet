"""Headless debugger probe for IDA Pro 9.2 (batch mode)."""

import ida_auto
import ida_dbg
import ida_ida
import ida_idd
import ida_pro


def log(name, value):
    print("DBGPROBE %s: %r" % (name, value))


def step(name, fn):
    try:
        value = fn()
        log(name, value)
        return value
    except Exception as exc:
        log(name, "ERROR %s: %s" % (type(exc).__name__, exc))
        return None


ida_auto.auto_wait()
step("loaded_before", ida_dbg.dbg_is_loaded)
step("load_linux", lambda: ida_dbg.load_debugger("linux", False))

entry = ida_ida.inf_get_start_ip()
log("entry", hex(entry))
step("add_entry_bpt", lambda: ida_dbg.add_bpt(entry, 0, ida_idd.BPT_SOFT))
step("bpt_qty_before", ida_dbg.get_bpt_qty)
step("request_run_to", lambda: ida_dbg.request_run_to(entry))
step("run_requests", ida_dbg.run_requests)
step("wait_start", lambda: ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP, 15))

log("state", step("state_after_start", ida_dbg.get_process_state))
log("thread_qty", step("thread_qty", ida_dbg.get_thread_qty))
tid = step("current_thread", ida_dbg.get_current_thread)
log("ip", step("ip", ida_dbg.get_ip_val))

regs = step("get_reg_vals", lambda: ida_dbg.get_reg_vals(tid))
if regs is not None:
    dbg = ida_idd.get_dbg()
    for idx, regval in enumerate(list(regs)[:8]):
        info = dbg.regs(idx)
        step("reg_%s" % info.name, lambda rv=regval, inf=info: rv.pyval(inf.dtype))

ip = step("ip_again", ida_dbg.get_ip_val)
if ip is not None:
    step("read_mem", lambda: ida_idd.dbg_read_memory(ip, 16))

step("getn_bpt", lambda: (lambda b: (ida_dbg.getn_bpt(0, b), b.ea, b.type, b.enabled()))(ida_dbg.bpt_t()))
step("del_entry_bpt", lambda: ida_dbg.del_bpt(entry))

step("request_continue", ida_dbg.request_continue_process)
step("run_requests2", ida_dbg.run_requests)
step("wait_exit", lambda: ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP, 15))
step("state_after_exit", ida_dbg.get_process_state)

ida_pro.qexit(0)
