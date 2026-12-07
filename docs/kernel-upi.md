# Cellaris Kernel Service Manager & UPI v1 (Unified Process Interface)

## 1. Philosophy: The Kernel IS the Service Manager

Cellaris has **no separate `initd`, `systemd`, or `supervisord`**. The kernel core (`src/kernel/kernel.zig`) directly owns:
1. **Built-in kernel services** registered in the unified service table at boot (IDs `1..5`):
   - `#1 kernel.ufsi` (`RamFs`)
   - `#2 kernel.uci` (`KvConfig`)
   - `#3 kernel.uni` (`NetService` scoped factory)
   - `#4 kernel.upi` (`Kernel` service manager itself)
   - `#5 kernel.uconi` (`ConsoleService`)
2. **Unified Process = Service Model**: Every userland process is a managed Wasm service loaded from UFSI, verified at load time (zero WASI/env imports), granted explicit attenuated HMAC capabilities, and run under a fuel-preemptive goroutine scheduler:
   - `ServiceKind.oneshot` — runs `_start` to completion and exits (CLI commands, jobs, utilities).
   - `ServiceKind.daemon` — long-lived service with unlimited lifetime fuel (`fuel = null`) and optional kernel restart supervision (`RestartPolicy`: `never`, `on_failure`, `always`).

## 2. UPI v1 Operations (`InterfaceId.upi = 6`)

Exposed to authorized guests (such as `cellsh.wasm` or an orchestrator) through the standard `"cellaris"` Host ABI (`src/protocols/upi/v1.zig`):

| Opcode | Name | Request | Completion | Required Right |
|---|---|---|---|---|
| `1` | `SPAWN` | `kind \| restart_policy \| fuel \| name \| module_path \| grants[]` | `service_id` | `write` |
| `2` | `LIST` | `(empty)` | `count \| ServiceInfo[]` | `list` / `read` |
| `3` | `INFO` | `service_id` | `ServiceInfo` | `read` |
| `4` | `WAIT` | `service_id` | `state \| exit_code \| instructions \| goroutines` | `read` |
| `5` | `STOP` | `service_id` | `(empty)` | `delete` |
| `6` | `LOGS` | `service_id \| offset \| max_len` | `total_len \| data` | `read` |
| `7` | `RESTART` | `service_id` | `(empty)` | `write` |
| `8` | `REGISTER` | `kind_hint \| restart_hint \| name \| module_path` | `summary text` | `write` |
| `9` | `INSPECT` | `target (module path or service name)` | `manifest / unit summary` | `read` |
| `10` | `BIND` | `service \| port \| target_uri \| scope \| rights_override` | `binding summary` | `write` |
| `11` | `UNBIND` | `service \| port` | `(empty)` | `write` |
| `12` | `PROVIDERS` | `(empty)` | `formatted provider table` | `list` / `read` |
| `13` | `CREATE_VOLUME` | `volume_name` | `summary text` | `write` |
| `14` | `SET_DEFAULT` | `interface_id \| target_uri` | `(empty)` | `admin` / `write` |
| `15` | `START_UNIT` | `service_name` | `service_id` | `write` |
| `16` | `LOAD_MODULE` | `module_path \| alias` | `loaded module summary` | `admin` / `write` |
| `17` | `UNLOAD_MODULE` | `module_name` | `(empty)` | `admin` / `delete` |
| `18` | `LIST_MODULES` | `(empty)` | `formatted native module table` | `list` / `read` |
| `19` | `CLONE_UNIT` | `kind_hint \| restart_hint \| source_name \| new_name` | `cloned unit summary` | `write` |

## 3. Clean Preemptive Stopping

`UPI.STOP` sets the target service's atomic `stop_requested` flag, which `Scheduler.runStart()` checks on every fuel quantum (`4096` instructions) and idle tick. Even an infinite-loop CPU hog or a daemon parked inside `UNI.ACCEPT` stops cleanly within ~1 ms, shutting down its sockets and releasing all memory with zero leaks. Built-in `.kernel` services (`#1..#5`) cannot be stopped (`PermissionDenied`).

## 4. UConI v1 (`InterfaceId.uconi = 7`) & Cellaris Shell (`cellsh.wasm`)

Terminal I/O is itself an explicit capability (`src/protocols/uconi/v1.zig`, `src/services/uconi/uconi.zig`):
- `WRITE (1)`: writes bytes to the console (requires `write` right).
- `READ_LINE (2)`: asynchronously reads a line (requires `read` right).

`src/guest/apps/cellsh.zig` compiles to `zig-out/bin/cellsh.wasm` and runs as a sandboxed Wasm service inside the kernel — both on host (`cellaris-boot`) and bare-metal `aarch64` QEMU (see [bare-metal-aarch64.md](bare-metal-aarch64.md)). Boot into the live interactive shell with:

```sh
# Hosted mode (macOS / Linux)
zig build
./zig-out/bin/cellaris-boot

# Bare-metal aarch64 mode (QEMU virt / Apple Silicon HVF)
zig build run-qemu          # or: zig build run-qemu -Dhvf=true
```

Example session inside `cellsh.wasm` using the built-in `svc` service manager:
```text
cellaris> caps
cellaris> svc list
cellaris> svc units
cellaris> svc run /http-server.wasm --as webapp --daemon --grant ufsi --grant uci:webapp.:ro --grant uni:tcp:127.0.0.1:8080
cellaris> svc status webapp
cellaris> svc restart webapp
cellaris> svc logs webapp
cellaris> svc stop webapp
cellaris> svc define myweb /http-server.wasm --daemon --restart on-failure --grant ufsi --grant uci:webapp.:ro
cellaris> svc enable myweb
cellaris> svc start myweb
cellaris> exit
```

## 5. Embedded Service Manifests, Multi-Instance Providers & Named Port Wiring

WebAssembly service binaries can carry a declarative UTF-8 TOML manifest directly in their header as Wasm Custom Section `"cellaris.manifest"` (built and validated at compile time via `embed-manifest`):

```toml
id = "file-server"
description = "Read-only file storage service with separate audit log volume"
kind = "daemon"

[[provides]]
port = "output"
  [provides.protocol]
  id = "ufsi"
  version = "v1"
  capabilities = ["ufsi:Read", "ufsi:ReadByte", "ufsi:ReadStream", "ufsi:Traverse"]

[[depends.required]]
  [depends.required.protocol]
  id = "ufsi"
  version = "v1"
  capabilities = ["ufsi:Read", "ufsi:Traverse"]

[[depends.required]]
port = "logs"
  [depends.required.protocol]
  id = "ufsi"
  version = "v1"
  capabilities = ["ufsi:Traverse", "ufsi:Write", "ufsi:Append"]

[[depends.optional]]
port = "web-api"
  [depends.optional.protocol]
  id = "uni"
  version = "v1"
  capabilities = ["uni:RegisterPort", "uni:TcpServe", "uni:TcpRead", "uni:TcpWrite"]
```

- **Default & Named Providers**: Kernel services register under `<proto>://default` (e.g., `ufsi://default`), additional isolated RamFs volumes can be created via `svc volume create <name>` (`ufsi://<name>`), and user-space Wasm services exporting `[[provides]]` register live in-kernel IPC channels (`<proto>://<service>/<port>`, served via `USVC v1`).
- **Fine-Grained Capability Enforcement**: Manifest capabilities (`ufsi:Read`, `ufsi:Write`, `ufsi:Append`, `ufsi:Traverse`, `uni:TcpServe`, `uni:TcpRead`, `uni:TcpWrite`, etc.) are enforced at the opcode level and checked at `svc bind` / `svc start` time.
- **Port Discovery**: Guests discover multiple capabilities of the same interface by port name via `cellaris.cap_port(cap_id, ptr, cap)` (e.g. `UfsiClient.discoverPort("default")` and `UfsiClient.discoverPort("logs")`).

Example workflow inside `cellsh.wasm`:

```text
cellaris> svc inspect /file-server.wasm
cellaris> svc volume create logs
cellaris> svc register file-server.wasm --name my-fs
cellaris> svc bind my-fs logs ufsi://logs
cellaris> svc config my-fs set log_file /audit.log
cellaris> svc start my-fs
cellaris> svc providers
cellaris> svc register fs-reader.wasm --name reader
cellaris> svc bind reader default ufsi://my-fs/output
cellaris> svc start reader

# Or register, configure, and start in one command:
cellaris> svc volume create logs2
cellaris> svc register file-server.wasm --name fs1 --bind logs=ufsi://logs --set log_file=/a1.log --start

# Clone an existing service with a new ID and its own bindings/config (auto-starts by default):
cellaris> svc clone fs1 fs2 --bind logs=ufsi://logs2 --set log_file=/a2.log
cellaris> svc clone fs1 fs3 --no-start
```
