# DSOS Kernel Service Manager & UPI v1 (Unified Process Interface)

## 1. Philosophy: The Kernel IS the Service Manager

DSOS has **no separate `initd`, `systemd`, or `supervisord`**. The kernel core (`src/kernel/kernel.zig`) directly owns:
1. **Built-in kernel services** registered in the unified service table at boot (IDs `1..4`):
   - `#1 kernel.ufsi` (`RamFs`)
   - `#2 kernel.uci` (`KvConfig`)
   - `#3 kernel.uni` (`NetService` scoped factory)
   - `#4 kernel.upi` (`Kernel` service manager itself)
2. **Unified Process = Service Model**: Every userland process is a managed Wasm service loaded from UFSI, verified at load time (zero WASI/env imports), granted explicit attenuated HMAC capabilities, and run under a fuel-preemptive goroutine scheduler:
   - `ServiceKind.oneshot` — runs `_start` to completion and exits (CLI commands, jobs, utilities).
   - `ServiceKind.daemon` — long-lived service with unlimited lifetime fuel (`fuel = null`) and optional kernel restart supervision (`RestartPolicy`: `never`, `on_failure`, `always`).

## 2. UPI v1 Operations (`InterfaceId.upi = 6`)

Exposed to authorized guests (such as a future `dsh.wasm` shell or orchestrator) through the standard `"dsos"` Host ABI (`src/protocols/upi/v1.zig`):

| Opcode | Name | Request | Completion | Required Right |
|---|---|---|---|---|
| `1` | `SPAWN` | `kind \| restart_policy \| fuel \| name \| module_path \| grants[]` | `service_id` | `write` |
| `2` | `LIST` | `(empty)` | `count \| ServiceInfo[]` | `list` / `read` |
| `3` | `INFO` | `service_id` | `ServiceInfo` | `read` |
| `4` | `WAIT` | `service_id` | `state \| exit_code \| instructions \| goroutines` | `read` |
| `5` | `STOP` | `service_id` | `(empty)` | `delete` |
| `6` | `LOGS` | `service_id \| offset \| max_len` | `total_len \| data` | `read` |

## 3. Clean Preemptive Stopping

`UPI.STOP` sets the target service's atomic `stop_requested` flag, which `Scheduler.runStart()` checks on every fuel quantum (`4096` instructions) and idle tick. Even an infinite-loop CPU hog or a daemon parked inside `UNI.ACCEPT` stops cleanly within ~1 ms, shutting down its sockets and releasing all memory with zero leaks. Built-in `.kernel` services (`#1..#4`) cannot be stopped (`PermissionDenied`).
