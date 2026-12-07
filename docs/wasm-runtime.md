# Cellaris Sandboxed WebAssembly Runtime (Layer E)

## 1. Core Principle: Zero Bypass Paths

In Cellaris, user programs are **not** native ELF/Mach-O binaries with ambient access to OS syscalls, POSIX, or raw sockets. Every executable module is a **WebAssembly (`wasm32-freestanding`) binary** verified at load time by the Cellaris runtime:

1. **Strict Import Whitelist**: The module may import functions **only** from the `"cellaris"` host module, with exact canonical signatures. Importing WASI (`wasi_snapshot_preview1`), `env`, or imported host memory/tables/globals is rejected before a single instruction runs (`error.ForbiddenImport` / `error.InvalidImportSignature`).
2. **Zero Ambient Authority (Capabilities)**: Guests cannot forge `EndpointId`s or `InterfaceId`s. At launch, the host grants explicit `CapId`s (`1..N`). When a guest calls `cellaris.submit(cap_id, ...)`, the host fills in `interface`, `interface_version`, and routing target directly from the capability.
3. **Resource Isolation**:
   - **CPU / Fuel metering**: Every Wasm instruction consumes 1 unit of fuel; infinite loops trap with `error.OutOfFuel`.
   - **Memory quota**: Linear memory is capped at `max_memory_pages` (default 256 pages = 16 MiB); every load/store/bulk op is bounds-checked.
   - **Call & stack limits**: Bounded call depth (`max_call_depth`) and value stack (`max_stack_values`).

## 2. The Cellaris Host ABI (`module = "cellaris"`)

Only **9 host functions** exist. All system interfaces (`UFSI`, `UTI`, `UNI`, `UCI`, `UPI`, `UConI`, `USVC`) run strictly on top of these primitives without adding new syscalls:

| Function | Signature | Description |
|---|---|---|
| `cap_count` | `() -> i32` | Number of capabilities granted to this guest. |
| `cap_info` | `(cap_id: i32, out_ptr: i32) -> i32` | Writes 8 bytes `[interface_id: u16, interface_version: u16, reserved: u32]`. |
| `cap_port` | `(cap_id: i32, out_ptr: i32, out_cap: i32) -> i32` | Writes the UTF-8 named port bound to `cap_id` (e.g. `"default"`, `"logs"`, `"output"`); returns byte length. |
| `submit` | `(cap_id: i32, opcode: i32, req_ptr: i32, req_len: i32, out_op_id_ptr: i32) -> i32` | Submits an async Cellaris request on `cap_id`; writes `u64` `OperationId`. |
| `poll` | `(cap_id: i32, op_id: i64) -> i32` | Non-blocking state query (`PollState` or negative `AbiStatus`). |
| `wait` | `(cap_id: i32, op_id: i64, timeout_ms: i64, out_buf_ptr: i32, out_buf_cap: i32, out_meta_ptr: i32) -> i32` | Blocks until completion/failure/unknown; writes payload + 12-byte metadata `[kind: u32, len_or_code: u32, accepted: u32]`. |
| `wait_any` | `(cap_id: i32, timeout_ms: i64, out_op_id_ptr: i32) -> i32` | Waits for any operation on `cap_id` in completion order; writes `u64` `OperationId`. |
| `abandon` | `(cap_id: i32, op_id: i64) -> i32` | Drops local tracking of an in-flight operation. |
| `log` | `(ptr: i32, len: i32) -> i32` | Bounded diagnostic log output (controlled by host). |

Wasm service binaries may also embed a compile-time validated UTF-8 TOML manifest in Wasm Custom Section `"cellaris.manifest"` (see [kernel-upi.md](kernel-upi.md)) and export protocol providers to peer services via **`USVC v1`**.

## 3. Usage

Build all binaries including the freestanding Wasm guest (`zig-out/bin/ufsi-app.wasm`) and runner (`zig-out/bin/cellaris-exec`):

```sh
zig build
```

Run `ufsi-app.wasm` against an in-process RAMFS capability (zero sockets, SIP-style):

```sh
./zig-out/bin/cellaris-exec ./zig-out/bin/ufsi-app.wasm --in-memory-ramfs
```

Run `ufsi-app.wasm` against a live `ramfs-server` over Unix socket or TCP:

```sh
./zig-out/bin/ramfs-server --listen tcp:127.0.0.1:7171#1 &
./zig-out/bin/cellaris-exec ./zig-out/bin/ufsi-app.wasm --cap ufsi=tcp:127.0.0.1:7171#1
```

## 4. Architecture Readiness for Custom Cellaris Bytecode

`src/exec/host.zig` is intentionally **engine-agnostic**: it operates purely on a guest byte slice (`guest_mem: []u8`) and a `CapTable`. A future custom Cellaris bytecode VM (with native `SUBMIT`/`WAIT` instructions, unforgeable capability registers, and cooperative reduction scheduling) can bind directly to `exec_host.Host` without changing any protocol, transport, or service code.
