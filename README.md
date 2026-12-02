# idasrv

Local JSON-RPC bridge for IDA Pro 9.2 and IDAPython. It exposes database queries,
decompilation, debugger control, breakpoints, memory access, arbitrary Python
execution and an event stream over loopback HTTP.

The listener binds only to `127.0.0.1`. There is no authentication, authorization,
RPC-method filtering or client isolation: **any local process that can reach the
port has the same control over IDA as the IDA process itself.**

## Install

Keep the checkout in place and link the entry point into the `c4b` plugin
directory. The loader resolves the symlink and imports `idasrv` from the working
tree, so after a code change only an IDA restart is needed:

```bash
ln -sfn /path/to/IdaNet/idasrv_plugin.py \
        /path/to/ida-pro-9.2/plugins/c4b/idasrv_plugin.py
```

`plugins/c4b_toolbar.py` loads every top-level `*.py` file from `plugins/c4b`
and calls its `PLUGIN_ENTRY()`. The entry point inserts this checkout at the
front of `sys.path`, so the stale `plugins/c4b/idasrv` copy (if any) is never
imported.

Restart IDA. The plugin starts automatically for each opened database and adds an
**IDA RPC Service** button to the `C4B Tools` toolbar. Its output is written to
the IDA Output window and stderr.

The code targets the Python runtime bundled with IDA 9.2 (Python 3.13). No extra
packages are required.

## Settings dialog

Open the non-modal **IDA RPC Service** dialog from the `C4B Tools` toolbar (or
run the `idasrv` plugin). The dialog contains:

- the `Started` checkbox: checking it starts the listener for the current
  database, unchecking it stops the listener and removes the discovery record;
- editable fields for all public `IDASRV_*` settings;
- a live status block with the instance ID, endpoint, PID, database context,
  method count, debugger state and the last error.

Settings are stored in:

```text
${HOME}/.idapro/idasrv/settings.json
```

Environment variables remain supported as initial defaults. Once settings have
been saved from the dialog, the JSON file is authoritative.

Changing listener parameters (`IDASRV_PORT`, `IDASRV_PORT_BASE`,
`IDASRV_PORT_COUNT`, `IDASRV_MAX_BODY`, `IDASRV_SSE_KEEPALIVE`) or
`IDASRV_BRIDGE_TIMEOUT` restarts a running service when **Apply** is pressed.
`IDASRV_DEBUG` and `IDASRV_IDA_MSG` take effect immediately.

## Discovery

On startup the plugin writes a discovery record:

```text
${HOME}/.idapro/idasrv/instances/<instance_id>.json
```

The directory is mode `0700`, the record is mode `0600`. Example:

```bash
cat ~/.idapro/idasrv/instances/*.json | jq .
```

The instance ID is the binary name, for example:

```text
SampleApp
```

When several IDA instances are running, pin the intended one with
`X-IDA-Instance` on any request.

## HTTP endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /healthz` | Instance identity, server address, uptime and method count |
| `GET /methods` | Method catalogue grouped by namespace |
| `POST /rpc` | JSON-RPC 2.0, single request or batch |
| `GET /events` | Server-Sent Events stream (`text/event-stream`) |
| `GET /` | Dark dashboard for the current binary, job history and RPC documentation |

Open the listener URL in a browser to use the dashboard. The binary tab shows
the current database, address range, and debugger state. IdaNet refreshes its
RPC context on database open and close and keeps the listener port. Job tickets
belong to the context that issued them. The jobs tab refreshes
while open and shows ticket status, progress, and results. The help tab has a
searchable table of contents and method cards supplied by `system.method_help`.
Use `#help/hexrays.ctree` to link directly to a method. Requests with
`Accept: application/json` still receive the JSON endpoint index at `GET /`.

Port selection:

- `IDASRV_PORT` binds exactly that port.
- Otherwise `IDASRV_PORT_BASE` through `IDASRV_PORT_BASE + IDASRV_PORT_COUNT - 1`
  is tried in order.
- Defaults: `13370..13379`.

Initial environment defaults:

| Variable | Default | Meaning |
| --- | --- | --- |
| `IDASRV_PORT` | unset | Exact listener port |
| `IDASRV_PORT_BASE` | `13370` | First port in the fallback range |
| `IDASRV_PORT_COUNT` | `10` | Number of ports in the fallback range |
| `IDASRV_MAX_BODY` | `33554432` | Maximum HTTP request body, bytes |
| `IDASRV_SSE_KEEPALIVE` | `15` | SSE keepalive interval, seconds |
| `IDASRV_BRIDGE_TIMEOUT` | `10` | Default IDA main-thread call timeout, seconds |
| `IDASRV_DEBUG` | `0` | Log every JSON-RPC request/response and verbose transport/job diagnostics; debug lines are always mirrored to IDA Output |
| `IDASRV_IDA_MSG` | `1` | Mirror logs to the IDA Output window |

`IDASRV_BRIDGE_PUMP=1` is a test/embedding mode: a script must call
`ctx.bridge.pump()` on the IDA main thread. Do not set it for normal GUI use.

## Quick start

```bash
BASE=http://127.0.0.1:13370

curl -s "$BASE/healthz" | jq .
curl -s "$BASE/methods" | jq '.count, (.groups | keys)'

curl -s "$BASE/rpc" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":10,"method":"system.help","params":{}}' | jq .

curl -s "$BASE/rpc" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":11,"method":"system.method_help","params":{"name":"dbg.mem_read"}}' | jq .

curl -s "$BASE/rpc" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"dbg.status","params":{}}' | jq .

curl -s "$BASE/rpc" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"idb.functions","params":{"offset":0,"limit":20}}' | jq .

curl -s "$BASE/rpc" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"idb.decompile","params":{"ea":"0x401000"}}' | jq .

curl -s "$BASE/rpc" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":4,"method":"script.exec","params":{"code":"result = 40 + 2"}}' | jq .
```

To pin one of several IDA instances:

```bash
curl -s "$BASE/rpc" \
  -H 'Content-Type: application/json' \
  -H 'X-IDA-Instance: SampleApp' \
  -d '{"jsonrpc":"2.0","id":1,"method":"system.status","params":{}}'
```

A wrong instance header returns JSON-RPC `-32004` and HTTP `409`.

## Self-documentation

Agents should start with `system.help`. It returns every live method grouped by
namespace with a summary, `kind`, required parameters and optional parameters.

For one method, call `system.method_help` with its exact name. The result includes:

- required and optional inputs with types, defaults and constraints;
- the expected return shape;
- possible JSON-RPC errors with codes and recovery hints;
- the job workflow for asynchronous `kind: "job"` methods.

```bash
curl -s "$BASE/rpc" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"system.help","params":{"group":"dbg"}}' | jq .

curl -s "$BASE/rpc" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"system.method_help","params":{"name":"dbg.start"}}' | jq .
```

## Regex filters

Every list-oriented method accepts optional `*_regex` filters. They use Python
`re.search`, so the expression matches anywhere in the value; matching is
case-insensitive by default and can be changed for a subexpression with
`(?-i:pattern)`. Filters are applied before pagination. `count` is the number of
rows returned, and `total`, where present, counts all filtered rows.
An invalid expression returns `-32602 INVALID_PARAMS` with the
offending field in `data.field`.

Examples:

```bash
# Functions whose names contain dialog/show, case-insensitive
curl -s "$BASE/rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"idb.functions","params":{
        "name_regex":"dialog::show", "offset":0, "limit":50}}' | jq .

# Strings containing token or password
curl -s "$BASE/rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"idb.strings","params":{
        "text_regex":"token|password"}}' | jq .

# Loaded shared objects only
curl -s "$BASE/rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"dbg.modules","params":{
        "name_regex":"\\.so"}}' | jq .

# Job methods in the dbg namespace
curl -s "$BASE/rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":4,"method":"jobs.list","params":{
        "method_regex":"^dbg\\."}}' | jq .
```

Use `system.method_help` on a specific list method to see its available filter
fields, for example `name_regex`, `text_regex`, `address_regex`, `module_regex`
or `condition_regex`.

## Jobs and tickets

Fast calls are synchronous. Operations that start, resume or wait for a debuggee
return a job record instead of blocking the HTTP request. JSON-RPC `id` correlates
one request/response; `job_id` is the durable ticket for the operation.

Start a process to receive a `job_id` immediately.

```bash
curl -s "$BASE/rpc" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"dbg.start","params":{
        "path":"/path/to/SampleApp",
        "args":"",
        "debugger":"linux"
      }}'
```

Poll the ticket, then fetch the result:

```bash
curl -s "$BASE/rpc" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"jobs.status","params":{"job_id":"JOB_ID"}}'

curl -s "$BASE/rpc" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"jobs.result","params":{"job_id":"JOB_ID"}}'
```

`jobs.result` returns `-32021` until the job is terminal. Other job methods are
`jobs.list`, `jobs.wait` and `jobs.cancel`. Passing `"wait":true` to a
`kind=job` method performs a bounded wait and returns the finished job snapshot,
or the same snapshot with `"wait_timed_out":true`.

Job states:

```text
accepted -> queued -> running -> succeeded | failed | cancelled | timeout
```

### Deferred reads

Methods advertised with `supports_defer: true` accept `params.defer: true`.
The method returns a queued ticket. Fetch the payload when needed with
`jobs.result { "job_id": "…" }`. Omitting `defer` or passing `false` on an
eligible method gives its usual synchronous result. `GET /methods`,
`system.help` and `system.method_help` advertise support and the parameter
schema.

Submit independent reads as a single JSON-RPC batch.

```bash
curl -s "$BASE/rpc" -H 'Content-Type: application/json' \
  -d '[
    {"jsonrpc":"2.0","id":"strings","method":"idb.strings","params":{"defer":true,"limit":100}},
    {"jsonrpc":"2.0","id":"names","method":"idb.search_name","params":{"defer":true,"name_regex":"SampleDialog","limit":100}}
  ]'
```

The two read workers process tickets independently of the debugger queue.
Each worker still dispatches IDA calls to the IDA main thread. The read sees
the database when it executes. A batch supplies independent jobs and carries
no guarantee of a common database snapshot or completion order.

Deferred tickets have `deferred: true` and `result: null`. The
`result_available` field indicates whether the payload is ready. This keeps
large results out of status, job lists and SSE events. `jobs.result` returns
the usual method result or its RPC error. An invalid regex submitted with
`defer: true` fails the ticket and `jobs.result` reports `INVALID_PARAMS`
with `data.field`.

Cancellation skips a queued read. If IDA is already processing a read, it may
finish the call and the job discards the result. Completed tickets share the
job history limit of 1024 records and expire after 10 minutes.

| Group | Methods that accept `defer` |
| --- | --- |
| `idb` | `bytes_original`, `comment_extra_get`, `comment_func_get`, `comment_get`, `decompile`, `disasm`, `entries`, `function_chunks`, `function_get`, `functions`, `imports`, `info`, `item_info`, `name_demangle`, `name_get`, `search_bytes`, `search_name`, `search_string`, `segments`, `strings`, `xrefs` |
| `types` | `get`, `get_at`, `list`, `prototype_get`, `til_list` |
| `hexrays` | `comment_get`, `ctree`, `decompile_info`, `lvars`, `microcode` |

Commands such as `dbg.start`, `dbg.continue`, `dbg.suspend` and `dbg.exit`
continue to return their normal debugger tickets and use the single debugger
queue. Live debugger reads, database edits, commands that depend on the
current UI selection, and `system.*` and `jobs.*` calls use their existing
execution modes. Passing `defer` to a method outside the table returns
`INVALID_PARAMS` with `data.field` set to `defer`.

## Events

```bash
curl -N "$BASE/events"
curl -N "$BASE/events?events=dbg.bpt,dbg.exception,dbg.process_exit"
curl -N "$BASE/events?job_id=JOB_ID"
```

Debugger events include `dbg.process_start`, `dbg.process_attach`,
`dbg.process_exit`, `dbg.thread_start`, `dbg.thread_exit`, `dbg.library_load`,
`dbg.library_unload`, `dbg.bpt`, `dbg.exception`, `dbg.suspended`, step events,
`dbg.run_to`, `dbg.trace` and `dbg.request_error`. Job transitions are emitted as
type `job` with a `job_id`.

## API layout

Each RPC method is defined in its own module and exported as one module-level
`METHOD` object. The registry discovers modules recursively at startup.

```text
idasrv_plugin.py                 IDA plugin entry point
idasrv/
  plugin.py                      plugin lifecycle
  context.py                     application composition
  server.py                      loopback HTTP + SSE
  jsonrpc.py                     JSON-RPC 2.0 dispatcher
  bridge.py                      serialization onto the IDA main thread
  debugger.py                    DBG_Hooks, state and debugger operations
  jobs/manager.py                ticket queue and state machine
  events/bus.py                  event fan-out
  api/
    system/                      status, methods, discovery, shutdown
    jobs/                        status, list, result, wait, cancel
    dbg/                         debugger lifecycle, registers, memory, breakpoints
    idb/                         database symbols, bytes, comments, functions, segments and xrefs
    types/                       local types, function prototypes and type libraries
    hexrays/                     decompiler metadata, local variables, comments and cache
    analysis/                    saving, undo and redo, database flags and autoanalysis
    script/                      arbitrary IDAPython execution
```

Method namespaces are organizational only. They do not enforce permissions.

Debugger lifecycle jobs: `dbg.start`, `dbg.attach`, `dbg.detach`, `dbg.exit`,
`dbg.suspend`, `dbg.continue`, `dbg.step_into`, `dbg.step_over`,
`dbg.step_until_ret`, `dbg.run_to`, `dbg.wait`.

Synchronous debugger calls: `dbg.status`, `dbg.load`, `dbg.processes`,
`dbg.threads`, `dbg.modules`, `dbg.regs`, `dbg.reg_set`, `dbg.stack`,
`dbg.mem_read`, `dbg.mem_write`, `dbg.mem_map`, `dbg.bpt_list`, `dbg.bpt_add`,
`dbg.bpt_del`, `dbg.bpt_enable`, `dbg.bpt_disable`, `dbg.bpt_cond`,
`dbg.event_last`, `dbg.select_thread`, `dbg.suspend_thread`, `dbg.resume_thread`.

`dbg.mem_map` returns `{"count", "ranges", "source"}`. IDA's
`get_dbg_memory_info` returns `DRC_NOCHG` (-6) while keeping the caller's vector
untouched, so the plugin reuses one vector per instance. If IDA has no snapshot
yet, it falls back to `ida_idd.dbg_get_memory_info()` and, for a local Linux
debuggee, to `/proc/<tid>/maps`; `source` reports `ida_dbg`, `ida_idd` or
`procfs`.

## Database, types and analysis

The registry exposes 148 RPC methods. The coverage table lists each method and
its IDAPython entry point. [IDA 9.2 coverage](docs/ida92-rpc-coverage.md)

- `idb` reads and edits names, comments, bytes, items, entries, functions,
  frames, segments and cross-references. It also exposes disassembly,
  decompilation and database search.
- `types` manages local types, structure and enum members, function prototypes,
  argument types and type libraries.
- `hexrays` exposes ctree, microcode, decompilation metadata, local variables,
  user comments and cache controls. Use `idb.decompile` to retrieve pseudocode text.
- `analysis` saves the database, controls undo and redo, and runs autoanalysis.
  `analysis.reload` overwrites database bytes from the supplied input file and
  requires both `path` and `is_remote`.

All four namespaces use synchronous calls. Use `system.method_help` to get an
exact parameter schema. These examples use the loopback endpoint in `BASE`.

```bash
curl -s "$BASE/rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"idb.function_chunks","params":{"ea":"0x401000","limit":20}}'

curl -s "$BASE/rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"types.declare","params":{"decl":"struct Record { int count; };"}}'

curl -s "$BASE/rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"hexrays.lvars","params":{"ea":"0x401000","name_regex":"^arg"}}'

curl -s "$BASE/rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":4,"method":"analysis.auto_wait_range","params":{"start":"0x401000","end":"0x401100"}}'
```

### Structured Hex-Rays output

Both exports return JSON with `schema_version: 1`. Call `system.method_help` for
the parameter and result schemas. Addresses are hexadecimal strings or `null`.
Ctree integer literals, switch values and microcode integer operands use hex
strings to preserve 64-bit precision in JavaScript. Floating-point constants
use Hex-Rays' string representation.

```bash
curl -s "$BASE/rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":5,"method":"hexrays.ctree","params":{"ea":"0x401000","limit":50}}'

curl -s "$BASE/rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":6,"method":"hexrays.microcode","params":{"ea":"0x401000","maturity":"locopt","limit":4,"instruction_limit":20}}'
```

- **Ctree.** Index `nodes` by `id` and start at `root_id`. Each node has a
  symbolic `op` such as `cit_if`, a native `opcode`, and `children` with
  named, ordered arrays of node IDs. For example, an `if` has `condition`,
  `then` and `else` arrays. Operator-specific fields are in `data`. Nodes
  refer to local variables by the index used by `hexrays.lvars`. To assemble a
  complete tree, follow `next_offset` without filters. With `op_regex` or
  `address_regex`, a reference can point to a node outside the result.
- **Microcode.** Index `blocks` by `id` and follow `successors` or
  `predecessors`. Each instruction has an `op` such as `m_mov` and nullable
  `operands.left`, `operands.right` and `operands.destination` slots. Dispatch
  on the operand's `kind`. For example, `mop_n` has `value`, `mop_b` has
  `block_id`, and `mop_d` has a nested `instruction`. Nested expansion has
  a depth limit of 64. If it is reached, the affected operand has
  `truncated: true` and the page has `operands_truncated: true`.
  Follow `next_offset` for remaining blocks. To read more of a block, send
  its `block_id`, the same `maturity` and filters, and
  `instruction_offset: next_instruction_offset`. Block filters use
  `address_regex` and `block_regex`. `op_regex` filters top-level instructions
  within each block.

IDs and indices describe a single decompilation. Assemble pages against the
same IDB state and, for microcode, the same optimization stage.

## MCP mapping

The transport is deliberately MCP-friendly:

- `tools/list` can be generated from `GET /methods`.
- `tools/call` maps directly to one `POST /rpc` request.
- Long operations use the same `job_id` as a progress/cancellation handle.
- `GET /events` can feed resource updates or progress notifications.

No MCP server is embedded in this repository yet; it can be a separate adapter
without changing the IDA-side API.

## Verification

Unit tests, runnable with the system Python:

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q idasrv idasrv_plugin.py tools/idasrv_smoke.py
```

Headless IDA smoke test on a real binary:

```bash
IDAUSR=/path/to/ida-user \
PYTHONHOME=/path/to/python-3.13 \
/path/to/idat -A -B -o/tmp/SampleApp.i64 -L/tmp/ida.log \
  -S"$PWD/tools/idasrv_smoke.py" /path/to/SampleApp

cat /tmp/idasrv-smoke.json
```

The smoke client exercises HTTP when loopback sockets are available. If the host
forbids socket creation (for example a restricted sandbox), it falls back to the
same handlers in-process and reports `"mode":"inproc"` plus `transport_ok:false`.

## Error codes

| Code | Meaning |
| --- | --- |
| `-32600` | Invalid request |
| `-32601` | Unknown method |
| `-32602` | Bad parameters |
| `-32603` | Internal error |
| `-32004` | Instance mismatch |
| `-32010` | Debugger not loaded |
| `-32011` | Process is not suspended |
| `-32012` | Debugger/job queue busy |
| `-32013` | Timeout |
| `-32014` | Request rejected by IDA |
| `-32020` | Job not found |
| `-32021` | Job is not finished |
| `-32022` | Job cancelled |
| `-32023` | Server is shutting down |

## Security

- The listener is hard-coded to loopback and cannot be configured to bind a LAN
  interface.
- There is no auth layer by design. Any local user/process able to reach the port
  can call `script.exec`, read/write debuggee memory, control execution, or shut
  the server down.
- `script.exec` executes arbitrary Python inside the IDA process. Treat access to
  the port as equivalent to local code execution in the IDA session.
