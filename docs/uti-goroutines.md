# Cellaris UTI v1 — Go-Style Goroutines & Deterministic Scheduler

## 1. Architecture Overview

Cellaris implements a **Go-inspired goroutine concurrency model** on top of the resumable WebAssembly VM (`src/exec/wasm/vm.zig`) and the standard `"cellaris"` Host ABI (`src/exec/host.zig`) — requiring **zero new host syscalls**.

Key design pillars:
1. **Resumable Fibers (No Host Stack Recursion)**:
   - Each goroutine owns a lightweight `wasm_vm.Fiber` (explicit `CallFrame[]`, operand stack, locals pool, control labels) and a dedicated linear-memory **shadow stack slice** (default 32 KiB, automatically recycled on exit).
   - On every context switch, the scheduler saves and restores the Wasm `__stack_pointer` global (`global[0]`), enabling multiple goroutines inside a single Zig-compiled `.wasm` module to safely maintain independent call stacks while sharing linear memory.
2. **Deterministic Single-Threaded Preemptive Scheduler (`src/exec/scheduler.zig`)**:
   - **Fuel-quantum preemption**: Each goroutine executes up to `quantum` Wasm instructions per turn (default `4096`) via `Instance.step(&fiber, quantum, false)` before yielding to the back of `run_queue`. Tight CPU loops cannot starve peer goroutines.
   - **Non-blocking `cellaris.wait` / `cellaris.wait_any`**: Pending operations park the goroutine without blocking an OS thread; completions wake the goroutine cleanly at the exact next Wasm instruction.
   - **Deadlock detection**: Just like Go, if `run_queue` is empty, no timers or external I/O ops remain, and `main` (`gid = 1`) is still parked, the scheduler returns `error.Deadlock`.
   - **Ready for SMP & Bare-Metal**: Single-threaded deterministic mode maps 1-to-1 to a single-core bare-metal kernel (`M=1:N`) and is structured cleanly for future multi-core work-stealing (`M:N`).

## 2. UTI v1 Operations (`InterfaceId.uti = 2`)

| Opcode | Name | Semantics |
|---|---|---|
| `1` | `SPAWN` | Spawns a goroutine from Wasm funcref table index `(func_ref, arg, stack_size)` → `gid` |
| `2` | `YIELD` | Cooperative yield (`runtime.Gosched()`) |
| `3` | `SLEEP` | Parks goroutine until `duration_ms` elapses (virtual clock or real `Io`) |
| `4` | `JOIN` | Parks caller until `gid` exits, returning its `i64` exit value |
| `5` | `SELF_ID` | Returns current goroutine's `GoroutineId` (`1` = `_start`) |
| `6` | `CHAN_CREATE` | Creates an unbuffered (`capacity = 0`) or buffered (`capacity > 0`) CSP channel |
| `7` | `CHAN_SEND` | Sends message bytes; blocks if unbuffered/full, fails with `channel_closed` if closed |
| `8` | `CHAN_RECV` | Receives message bytes; blocks if empty, returns `closed = true` once closed & drained |
| `9` | `CHAN_CLOSE` | Closes channel, waking all receivers with EOF and failing pending senders |
| `10` | `CHAN_SELECT` | Atomic single-winner Go `select` across up to 16 recv/send arms, with optional non-blocking `default` |

## 3. Running the Demo

```sh
zig build
./zig-out/bin/cellaris-exec ./zig-out/bin/uti-app.wasm
```
