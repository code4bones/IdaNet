# Remote control plugin for IDA Pro 9.2 (IDAPython)

## 1. Verified environment

- IDA Pro 9.2.0.250908, Hex-Rays 9.2.0.250908.
- Python 3.13.12 (`cpython-3.13.12-linux-x86_64-gnu`), `.pyc` files are `cpython-313`.
- Qt 6 / PySide6. The PyQt5 layer is a GUI-only compatibility shim
  (`IDAPYTHON_USE_PYQT5_SHIM=1`); importing PySide6/PyQt5 under `idat` fails by design.
- `cfg/idapython.cfg`: `NAMESPACE_AWARE = YES`, `AUTOIMPORT_COMPAT_IDAAPI = YES`,
  `SCRIPT_TIMEOUT = 3`.
- Headless probes (`tools/ida92_probe.py`, `tools/ida92_dbg_probe.py`) confirmed:
  - `ida_kernwin.get_kernel_version()` -> `9.2`;
  - `ida_pro.is_main_thread()` -> `True` inside a `-S` script;
  - `ida_dbg.load_debugger("linux", False)` -> `True`;
  - breakpoint add/enumerate works before a process starts;
  - starting a debuggee is blocked in this sandbox by
    `PTRACE_KILL ... Operation not permitted`, so end-to-end debugger tests need a
    real GUI session with ptrace allowed.

`tools/ida92_info_probe.py`, run on SampleApp, additionally confirmed:

- `ida_ida.get_dbctx_id()` -> `0`, `ida_ida.get_dbctx_qty()` -> `1`;
- `ida_loader.get_path(PATH_TYPE_IDB)` -> the opened `.i64` path;
- `ida_nalt.get_input_file_path()` / `get_root_filename()` -> the original binary;
- `ida_ida.inf_get_version()` -> `920`, `inf_get_procname()` -> `metapc`;
- `inf_get_start_ea()`, `inf_get_main()`, `inf_get_min_ea()`, `inf_get_max_ea()`;
- `inf_get_filetype()`, `inf_get_ostype()`, `inf_get_apptype()`, `inf_get_abibits()`.

There is **no** dedicated IDA session/instance ID field in `info` or the kernel API.
`get_dbctx_id()` is only the database-context index inside one process.

### Session identity

The plugin uses the binary name as `instance_id`:

```text
instance_id = "<root filename>"
```

For `SampleApp.i64`, the ID is `SampleApp`. `system.status` and `GET /healthz`
return the full snapshot: `instance_id`, PID, `dbctx_id`, `dbctx_qty`, IDB/input
paths, root filename, IDA version, `inf` version, processor, and `started_at`.

For multi-instance discovery, write the same record to
`~/.idapro/idasrv/instances/<instance_id>.json` (mode `0600`) and remove it on
shutdown. Clients pin the instance and send `X-IDA-Instance`; a mismatch is
`-32004 instance_mismatch`.

### Trust model

There is no authentication, authorization, RBAC, scopes, profiles, or per-client
isolation. The server binds to loopback; any local process that can reach the
port can call any method. If a client can start or attach to the IDA process, it
already has the same privileges as IDA itself.

Method namespaces (`dbg.`, `idb.`, `jobs.`, `script.`) are only API organization.
They do not imply or enforce permissions.

## 2. Debugger API layers

### High-level: `ida_dbg`

Process lifecycle:

- `dbg_is_loaded()`, `load_debugger(name, use_remote)`, `dbg_get_name()`
- `set_remote_debugger(host, password, port=-1)`
- `start_process(path, args, sdir)` / `request_start_process(...)`
- `attach_process(pid, event_id)` / `request_attach_process(pid, event_id)`
- `detach_process()`, `exit_process()`, `suspend_process()`, `continue_process()`
- `get_process_state()` -> `DSTATE_NOTASK` / `DSTATE_SUSP` / `DSTATE_RUN`
- `is_debugger_busy()`, `dbg_can_query()`, `is_debugger_on()`
- `get_processes(procinfo_vec_t)` snapshot of OS processes

Execution:

- `request_continue_process()`, `request_continue_backwards()`
- `request_step_into()`, `request_step_over()`, `request_step_until_ret()`
- `request_run_to(ea)`, `request_suspend_process()`, `request_select_thread(tid)`
- `request_suspend_thread(tid)`, `request_resume_thread(tid)`

Threads / modules / stack:

- `get_thread_qty()`, `getn_thread(n)`, `getn_thread_name(n)`, `get_current_thread()`
- `select_thread(tid)`, `suspend_thread(tid)`, `resume_thread(tid)`
- `get_first_module(modinfo_t)`, `get_next_module(modinfo_t)`, `get_module_info(ea, mi)`
- `collect_stack_trace(tid, call_stack_t)`

Registers:

- `get_reg_val(name)`, `set_reg_val(name, value)` (current thread)
- `get_reg_vals(tid)` -> vector of `regval_t`
- `ida_idd.get_dbg().regs(i)` -> `register_info_t` (`name`, `dtype`, `flags`)
- `regval_t.pyval(register_info_t.dtype)` -> int / float / bytes
- `get_ip_val()`, `get_sp_val()`; both require a suspended debugger and return
  `None` when no process is present.

Memory:

- `ida_idd.dbg_read_memory(ea, size)` -> bytes or `None`
- `ida_idd.dbg_write_memory(ea, data)` -> bool
- `ida_idd.dbg_get_memory_info()` -> list of
  `(start_ea, end_ea, name, sclass, sbase, bitness, perm)` tuples
- `refresh_debugger_memory()`

Breakpoints:

- `add_bpt(ea, size=0, type=BPT_DEFAULT)` / `request_add_bpt(...)`
- `del_bpt(ea)`, `enable_bpt(ea)`, `disable_bpt(ea)`
- `get_bpt_qty()`, `getn_bpt(n, bpt_t)`, `get_bpt(ea, bpt_t)`, `exist_bpt(ea)`
- `bpt_t`: `ea`, `type`, `size`, `flags`, `pass_count`, `loc`, `enabled()`
- `idc.set_bpt_cond(ea, cond, is_lowcnd=0)` for conditions
- groups: `set_bpt_group`, `enable_bptgrp`, `del_bptgrp`, `list_bptgrps`
- type constants: `BPT_SOFT`, `BPT_EXEC`, `BPT_WRITE`, `BPT_READ`, `BPT_RDWR`,
  `BPT_DEFAULT`

Events:

- `DBG_Hooks` callbacks: `dbg_process_start/exit/attach/detach`,
  `dbg_thread_start/exit`, `dbg_library_load/unload`, `dbg_bpt`, `dbg_exception`,
  `dbg_suspend_process`, `dbg_step_into/over`, `dbg_run_to`, `dbg_trace`,
  `dbg_request_error`, `dbg_bpt_changed`.
- `wait_for_next_event(WFNE_*, timeout)` is a synchronous main-thread API.
  Do not call it from the HTTP server thread.
- `get_debug_event()`, `get_debugger_event_cond()`.

### Low-level: `ida_idd`

- `ida_idd.get_dbg()` -> `debugger_t *` for direct session operations
  (`read_memory`, `write_memory`, `read_registers`, `write_register`,
  `get_memory_info`, `get_debug_event`, `resume`, ...).
- `debugger_t.regs(i)` exposes the debugger's register table.
- `ida_idd.call_stack_t`, `regval_t`, `modinfo_t`, `memory_info_t`,
  `process_info_t`, `debug_event_t` are the serialization structures.

## 3. Threading and request model (critical)

The plugin's HTTP server lives on a background thread. IDA APIs are not thread-safe.

1. Every IDA/IDAPython call from the server thread must go through
   `ida_kernwin.execute_sync(fn, reqf)`.
2. Use `ida_pro.is_main_thread()` to call directly when already on the main thread.
3. The callable passed to `execute_sync` must catch all exceptions and return an
   integer (normally `0`); the real result is stored in a closure/box.
4. `MFF_WRITE` is the safe default for anything that can modify the database or
   debugger state; `MFF_READ` for pure queries. `MFF_WRITE` also waits while a
   modal dialog is open, so every bridge call needs a timeout and a 503 response.
5. `ida_dbg.request_*` only posts a request to the debugger queue. Completion is
   delivered asynchronously through `DBG_Hooks`, not by the request call itself.
6. Do not block the main thread in `wait_for_next_event()` from a remote request.
   Keep a map of pending RPC calls and resolve them from hooks:
   - `dbg_process_start` -> `dbg.start`
   - `dbg_process_attach` -> `dbg.attach`
   - `dbg_suspend_process` / `dbg_bpt` / `dbg_step_*` / `dbg_exception` -> `dbg.wait`
   - `dbg_process_exit` / `dbg_process_detach` -> lifecycle completion
   - `dbg_request_error` -> fail the oldest pending command of that type
7. `run_requests()` is only needed by main-thread scripts that launch the debugger;
   in GUI mode the debugger loop processes the queue itself.

## 4. Plugin architecture

Implemented layout:

```text
idasrv_plugin.py                 IDA plugin entry point (PLUGIN_ENTRY)
idasrv/
  plugin.py                      IdaSrvPlugin lifecycle, PLUGIN_KEEP | PLUGIN_HIDE
  ui.py                          non-modal settings form and C4B toolbar action
  settings.py                    persisted ServiceSettings and runtime settings store
  context.py                     AppContext: bridge, instance, jobs, events, server
  server.py                      ThreadingHTTPServer + JSON-RPC + SSE
  jsonrpc.py                     JSON-RPC 2.0 single/batch dispatcher
  bridge.py                      execute_sync serialization onto the IDA main thread
  debugger.py                    DBG_Hooks, state tracking and debugger operations
  instance.py                    instance ID and discovery records
  registry.py                    recursive METHOD discovery
  jobs/manager.py                job queue, state machine and TTL cleanup
  events/bus.py                  event fan-out and SSE formatting
  api/base.py                    MethodSpec and submit_job helper
  api/<group>/<method>.py        one RPC method per file, one directory per group
```

The registry walks `idasrv.api` recursively at startup. Every non-private module
may export one module-level `METHOD = MethodSpec(...)`. The method name is
independent of the file name (for example `continue_.py` exports
`dbg.continue`), so reserved Python keywords do not leak into the public API.

Plugin behaviour:

- `init()` activates the persisted settings, tries to construct `AppContext`,
  then registers the settings action on the `C4B Tools` toolbar. A failed
  listener start is not fatal: the dialog remains available so the port can be
  corrected and the service started again.
- `term()` closes the settings form, unregisters the toolbar action, stops the
  server, jobs, events and hooks, and removes the discovery record.
- The service is per database; `PLUGIN_FIX` is intentionally not used.
- Core service modules do not import Qt. `idasrv/ui.py` imports PySide6 only
  when the form is created, so headless `idat` operation is unaffected.

Settings and UI:

- Public `IDASRV_*` values are persisted in
  `~/.idapro/idasrv/settings.json` (directory `0700`, file `0600`). Environment
  variables provide initial defaults; the JSON file wins after the first save.
- The `Started` checkbox owns the runtime lifecycle. Checking it starts a fresh
  `AppContext`; unchecking it stops the current context. `AppContext` is
  one-shot, so every restart constructs a new instance.
- Listener values, body limits, SSE keepalive and bridge timeout require a
  restart. `IDASRV_DEBUG` and `IDASRV_IDA_MSG` are read dynamically and apply
  immediately.
- With `IDASRV_DEBUG=1`, `jsonrpc.py` logs each request, successful response or
  RPC error, including method, JSON-RPC ID and a size-limited params excerpt.
  Debug output is always mirrored to the IDA Output window.

Transport:

- HTTP/1.1 + JSON-RPC 2.0 on `127.0.0.1:<port>` (`POST /rpc`).
- `GET /healthz`, `GET /methods`, `GET /events` (SSE), `GET /` (endpoint index).
- Port selection: `IDASRV_PORT` for an exact port, otherwise
  `IDASRV_PORT_BASE..IDASRV_PORT_BASE + IDASRV_PORT_COUNT - 1`, default
  `13370..13379`.
- Local-only, no Bearer auth, no roles, no ACL. Bind `127.0.0.1`; the host is not
  configurable. Do not open the listener on `0.0.0.0`.
- Publish instance metadata to `~/.idapro/idasrv/instances/<instance_id>.json`
  (directory `0700`, record `0600`) and return `X-IDA-Instance` on every
  response. A mismatched `X-IDA-Instance` request header is rejected with
  `-32004 instance_mismatch`.
- One `ThreadingHTTPServer`, one `queue.Queue` per SSE subscriber, a monotonic
  event counter, and a lock-protected bridge/job state.
- All addresses are serialized as hex strings (`"0x7ff..."`); memory is base64;
  sizes and thread/process IDs are decimal integers.

## 5. RPC surface (implemented)

System / instance:

- `system.help {group?, kind?, name_regex?}` -> grouped, agent-oriented catalogue
  with summaries and required/optional parameter names
- `system.method_help {name}` -> full method contract: parameter schema and
  optionality, return value, RPC errors and job workflow
- `system.status` -> `instance_id`, PID, `dbctx_id`, IDB/input paths, IDA/inf
  versions, processor, server address, debugger summary and method count
- `system.methods {name_regex?}` -> raw method catalogue grouped by namespace
- `rpc.discover` -> alias for `system.methods` for JSON-RPC discovery clients
- `system.shutdown` -> stop the HTTP server, jobs, events and debugger hooks

Jobs / tickets:

- `jobs.status {job_id}`, `jobs.result {job_id}`, `jobs.list {state?, method_regex?, limit?}`,
  `jobs.wait {job_id, timeout_ms?}`, `jobs.cancel {job_id}`
- `jobs.result` returns `-32021` until the job reaches a terminal state.

Debugger:

- `dbg.status` -> loaded, debugger name, process state, current tid/ip
- `dbg.load {name, remote?}` -> load a debugger backend without starting
- `dbg.processes` -> OS process snapshot
- `dbg.start {path?, args?, sdir?, debugger?, remote?}` -> job completing on
  `dbg_process_start`
- `dbg.attach {pid}` -> job completing on `dbg_process_attach`
- `dbg.detach`, `dbg.exit`, `dbg.suspend`, `dbg.continue` -> jobs
- `dbg.step_into`, `dbg.step_over`, `dbg.step_until_ret`, `dbg.run_to {ea}`,
  `dbg.wait {timeout_ms?}` -> jobs
- `dbg.threads`, `dbg.modules`, `dbg.select_thread`, `dbg.suspend_thread`,
  `dbg.resume_thread`
- `dbg.regs {tid?}`, `dbg.reg_set {name, value, tid?}`
- `dbg.stack {tid?}`
- `dbg.mem_read {ea, size}`, `dbg.mem_write {ea, data | data_hex}`, `dbg.mem_map`
- `dbg.bpt_list`, `dbg.bpt_add`, `dbg.bpt_del`, `dbg.bpt_enable`,
  `dbg.bpt_disable`, `dbg.bpt_cond`
- `dbg.event_last` -> last `debug_event_t` snapshot

IDB / IDAPython:

- `idb.info`, `idb.functions`, `idb.disasm`, `idb.decompile`, `idb.segments`,
  `idb.xrefs`, `idb.strings`, `idb.imports`
- `script.exec {code}` -> execute a Python snippet in the IDA process; no gate.

The coverage matrix lists all 148 methods, including the extended database,
types, Hex-Rays and analysis APIs. [IDA 9.2 coverage](ida92-rpc-coverage.md)

Events are not an RPC method. `GET /events` is an SSE stream with optional
`?events=dbg.bpt,dbg.exception,dbg.process_exit` and `?job_id=...` filters.
Debugger event types include `dbg.process_start`, `dbg.process_attach`,
`dbg.process_exit`, `dbg.thread_start`, `dbg.thread_exit`, `dbg.library_load`,
`dbg.library_unload`, `dbg.bpt`, `dbg.exception`, `dbg.suspended`, step events,
`dbg.run_to`, `dbg.trace` and `dbg.request_error`; job transitions use type
`job`.

Each method lives in its own file under `idasrv/api/<group>/`. Namespaces are
organizational only: there is no scope check, no profile filtering and no role
separation. `GET /methods` is a convenience for the MCP adapter; it returns the
same method list without permission metadata.

Error codes:

- `-32600` invalid request, `-32601` unknown method, `-32602` bad params
- `-32004` instance mismatch (or unknown/stale `instance_id`)
- `-32010` debugger not loaded, `-32011` process not suspended,
  `-32012` debugger busy, `-32013` timeout, `-32014` request rejected by IDA
- `-32020` job not found, `-32021` job not finished, `-32022` job cancelled,
  `-32023` server is shutting down

Minimal client flow:

```bash
# discover the instance
curl -s http://127.0.0.1:13370/healthz

# fast call
curl -s http://127.0.0.1:13370/rpc \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"dbg.status","params":{}}'

# long call -> job id
curl -s http://127.0.0.1:13370/rpc \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"dbg.continue","params":{"wait":false}}'

# poll the ticket
curl -s http://127.0.0.1:13370/rpc \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"jobs.status","params":{"job_id":"..."}}'
```

## 6. 9.2-specific pitfalls

- Suppress interactive debugger dialogs in remote mode: `dbg_bpt` and
  `dbg_exception` hooks should return `0` (never show), and set
  `DOPT_EXCDLG = EXCDLG_NEVER` (plus `DOPT_BPT_MSGS` as needed). Otherwise IDA
  can block the main thread on a modal dialog.
- Check `dbg_can_query()` before reads; `get_process_state()` and
  `is_debugger_busy()` decide whether memory/register access is safe.
- `get_ip_val()`/`get_sp_val()` return `None` unless the process is suspended.
- Use `getn_bpt` for enumeration; `get_bpt` needs an address.
- `attach_process` takes an `event_id`; default is `-1` (verify on the target
  debugger before hardcoding a specific event).
- `NAMESPACE_AWARE=YES`: avoid implicit sibling imports; add the plugin directory
  to `sys.path` or use an explicit package layout.
- Qt is 6.x; do not import PyQt5/PySide6 in the server code if it must also load
  under `idat`.
- 64-bit addresses do not fit JavaScript numbers; keep them as hex strings.
- `PLUGIN_FIX` keeps the server alive across database open/close, but then the
  plugin must reset debugger hooks/state on `NW_OPENIDB`/`NW_CLOSEIDB`. Without
  it the service is per-database, which is simpler and safer for v1.

## 7. Job/ticket model (MCP-ready)

### Two different identifiers

- JSON-RPC `id` correlates one transport request with one response. It is short-lived.
- `job_id` correlates a long-running operation across many messages: accept,
  progress, completion, cancellation, polling.

Do not overload one with the other. A synchronous `dbg.status` needs only a
JSON-RPC `id`; `dbg.continue(wait=true)` needs a `job_id`.

### Hybrid sync/async policy

Keep fast operations synchronous:

- `dbg.status`, `dbg.processes`, `dbg.threads`, `dbg.regs`, `dbg.mem_read`,
  `dbg.mem_map`, `dbg.bpt_list`, `dbg.bpt_add`, `dbg.bpt_del`.

Return `202 Accepted`-style result with `job_id` for operations that can block or
depend on the debuggee:

- `dbg.start`, `dbg.attach`, `dbg.continue`, `dbg.run_to`, `dbg.wait`,
  `dbg.step_*` when `wait=true`, optional `dbg.decompile_all`.

Rule of thumb: if it can exceed ~1-2 seconds or waits for a debugger event, it is
a job.

Selected synchronous IDB, type and Hex-Rays reads also accept `defer: true`.
Their tickets share the job API and event stream. Two independent workers
dispatch the database reads through the existing main-thread bridge.
Debugger-affecting commands continue through the single debugger lane.

### Job state machine

```
accepted -> queued -> running -> succeeded
                            \-> failed
                            \-> cancelled
                            \-> timeout
```

Job record:

```json
{
  "job_id": "01J...",
  "instance_id": "SampleApp",
  "state": "running",
  "method": "dbg.continue",
  "created_at": 1760000000.0,
  "updated_at": 1760000001.2,
  "progress": {"done": 0, "total": 1, "message": "waiting for stop"},
  "result": null,
  "error": null
}
```

Required properties: TTL/GC, max concurrent jobs, idempotency key for
side-effectful calls, and cancellation. `instance_id` is mandatory. Any client
may inspect or cancel any job on its instance.

### Debugger correlation

IDA's `request_*` queue does not carry our `job_id`. Keep **one debugger command
lane** (a mutex/queue for debugger-mutating commands). Then the in-flight command
has exactly one owner job, and `dbg_request_error` can fail it deterministically.
Read-only queries may bypass the lane.

Completion rules:

- `dbg.start` -> `dbg_process_start` or `dbg_request_error`, fail on timeout.
- `dbg.attach` -> `dbg_process_attach` or `dbg_request_error`.
- `dbg.continue` / `dbg.run_to` / `dbg.step_*` -> next `dbg_suspend_process`,
  `dbg_bpt`, `dbg_exception`, `dbg_process_exit`, or trace event.
- `dbg.wait` -> same stop set, without issuing a new execution command.
- A timeout does **not** necessarily mean failure: the process may still be
  running. Mark the job `timeout`, leave the process state observable, and let
  the client decide whether to `dbg.suspend` or keep waiting.

### Push first, polling as fallback

Preferred delivery:

- SSE `event: job` for plugin clients;
- MCP `notifications/progress` with the caller's `progressToken`;
- a custom MCP notification such as `notifications/ida/event` for debugger events.

Fallback for clients that cannot consume notifications:

- `jobs.status {job_id}`, `jobs.result {job_id}`, `jobs.cancel {job_id}`.

Polling must never be the only mechanism.

### MCP mapping

Recommended split:

- IDA plugin = job engine + JSON-RPC/SSE service inside the IDA process.
- MCP adapter = separate process (stdio or streamable HTTP) translating MCP tools
  to plugin RPC. This keeps MCP lifecycle independent of IDA and lets the adapter
  be restarted without touching the debugger.
- The adapter pins `instance_id` and sends `X-IDA-Instance` on every call. If IDA
  restarts or the database is reopened, the old instance disappears and the
  adapter re-discovers via the instance registry instead of reusing stale jobs.

If the target MCP revision supports the **Tasks** primitive, map `job_id` to the
MCP task id and use task status notifications. Otherwise expose:

- `ida_job_status(job_id)` -> state/progress/result/error
- `ida_job_cancel(job_id)`
- `ida_job_wait(job_id, timeout_ms)` only as a convenience tool; the adapter must
  still return control to the agent when the tool call times out.

Fast MCP tools return normally; slow tools return `{ "job_id": "..." }`
immediately. The agent then either receives a progress notification or calls
`ida_job_status` when it wants an update. This is the correct non-blocking shape.
All registered methods are exposed as MCP tools; there is no scope or profile
filtering.

Also support `notifications/cancelled`: cancellation of `continue` cannot rewind
execution, but it can stop the job waiter and optionally issue `dbg.suspend`.

## 8. Test plan

Headless note for this container: IDA needs a writable `IDAUSR` and
`PYTHONHOME` pointing at the selected uv Python 3.13 runtime; write the output
database under a writable path (`-o/tmp/...`). Without either, IDAPython fails to
initialize before the probe runs.

1. Headless (`idat -A -B -o/tmp/... -S...`): plugin import, instance ID and
   discovery file, RPC route table, JSON errors, `dbg.status` with no process,
   `dbg.load`, breakpoint add/list/del.
2. GUI with ptrace allowed: use SampleApp, stop at entry, read
   registers/memory, add/remove breakpoints, continue/step, stack trace, attach
   to a running process, detach/exit; verify no modal dialogs.
3. Concurrency: two clients, one long `dbg.continue(wait=true)` and one
   `dbg.status`; verify requests are serialized through `execute_sync` and events
   are delivered to both SSE subscribers.
4. Failure paths: debugger not loaded, process running, ptrace denied, timeout,
   malformed JSON, oversized body, instance mismatch.
5. Multi-instance: two IDA processes with different databases get distinct
   instance IDs and ports; a request pinned to instance A never reaches instance B.
