# Cellaris Architecture Overview

## 1. Core Philosophy

**Cellaris** is a **Distributed, Capability-Based Service Operating System Kernel** written in **Zig 0.17+**. It runs both as a standalone **bare-metal `aarch64` kernel** (QEMU `virt` / Apple Silicon HVF) and in **hosted mode** (macOS / Linux):

1. **Everything Is a Typed Service**: Filesystems (`UFSI`), configuration (`UCI`), goroutines/channels (`UTI`), networking (`UNI`), process/service supervision (`UPI`), console I/O (`UConI`), and user-space service providers (`USVC`) all share one 40-byte binary protocol envelope (`CLRS`).
2. **Zero-Syscall, Capability-Secured Sandboxing**: Userland applications compile to `wasm32-freestanding` with **zero POSIX and zero WASI imports** — only 9 `"cellaris"` hostcalls exist. Guests receive explicit, HMAC-SHA256-verified capability handles (`CapId`) bound to named ports.
3. **The Kernel Is the Service Manager**: There is no external `initd` or `systemd`. `Kernel` (`src/kernel/kernel.zig`) directly owns built-in facilities, oneshot tasks, supervised daemons, embedded TOML manifests, named port routing, and multi-instance service cloning (`svc clone`).
4. **Unified Wasm + Native Module Execution**: Untrusted workloads run inside fuel-preemptive Wasm sandboxes with `QuotaAllocator` memory budgets, while trusted drivers and stacks run natively via `cellaris_kmod_v1` (`include/cellaris_kmod.h`) as static `kmod://` built-ins or dynamic `.cmod` binaries — sharing the exact same manifest and provider registry.
5. **Freestanding Core**: `src/kernel_root.zig` has zero host OS, POSIX, or socket dependencies. Hosted extensions (`src/root.zig`) layer Unix/TCP transports and `UNI v1` networking on top without altering the core protocols or kernel abstractions.

## 2. Layered Architecture & Dependency Graph

```mermaid
flowchart TB
  subgraph LayerF["Layer F: Boot, Platform & Kernel Core"]
    ARCH["Bare-Metal aarch64<br/>src/arch/aarch64/"]
    BOOT["Hosted Launcher<br/>src/demos/cellaris_boot.zig"]
    KERN["Kernel Service Manager & Registry<br/>src/kernel/ (kernel, channel, quota, initrd, kmod_abi, dyn_loader)"]
    PAL["Platform Abstraction Layer<br/>src/pal/pal.zig"]
  end

  subgraph LayerE["Layer E: Guest Execution & Concurrency"]
    WASM["Resumable Wasm VM<br/>src/exec/wasm/ (module, vm)"]
    HOST["Engine-Agnostic Host ABI (9 calls)<br/>src/exec/host.zig"]
    SCHED["Fuel-Preemptive UTI Scheduler<br/>src/exec/scheduler.zig"]
  end

  subgraph LayerD["Layer D: Services, Native Modules & Clients"]
    SVCS["Built-in Services<br/>RamFs (+kmod), KvConfig (+kmod), UConI, NetService"]
    CMOD["Native C99 Module<br/>src/modules/c_memfs/ + include/cellaris_kmod.h"]
    GUESTS["Wasm Guests (Zig & AssemblyScript)<br/>src/guest/, guests/ts/"]
    CLIENTS["Hosted Clients & Demos<br/>src/clients/, src/demos/"]
  end

  subgraph LayerBC["Layers B & C: Hosted Runtime & Transports"]
    RT["Async Client / Server Runtime<br/>src/runtime/ (pending table, worker pool, backpressure)"]
    TR["Transports<br/>src/transports/ (Unix domain socket, TCP)"]
  end

  subgraph LayerA["Layer A: Transport-Neutral Protocols"]
    WIRE["Core Wire Framing, Auth & Manifests<br/>src/protocols/core/ (wire, auth, manifest, outcome)"]
    IFACES["Interfaces<br/>ufsi, uti, uni, uci, upi, uconi, usvc"]
  end

  ARCH --> KERN
  BOOT --> KERN
  KERN --> HOST
  KERN --> SCHED
  KERN --> SVCS
  KERN --> CMOD
  KERN --> PAL
  SCHED --> WASM
  SCHED --> HOST
  HOST --> WIRE
  HOST --> IFACES
  SVCS --> WIRE
  SVCS --> IFACES
  CMOD --> WIRE
  CLIENTS --> RT
  RT --> TR
  RT --> WIRE
  GUESTS --> HOST
```

## 3. Layer Breakdown

### Layer A — Protocol Definitions (`src/protocols/`)
- [`core/wire.zig`](../src/protocols/core/wire.zig): Fixed 40-byte little-endian `CLRS` envelope, bounds-checked `Encoder`/`Decoder`, message categories, and canonical error codes.
- [`core/auth.zig`](../src/protocols/core/auth.zig): HMAC-SHA256 capability token minting/verification and fine-grained `Rights` bitmask (`read`, `write`, `delete`, `list`, `admin`, `append`, `serve`, `connect`, `traverse`, etc.).
- [`core/manifest.zig`](../src/protocols/core/manifest.zig): Embedded UTF-8 TOML manifest parser (`[[provides]]`, `[[depends.required]]`, `[[depends.optional]]`).
- Interface codecs: `ufsi/v1.zig`, `uti/v1.zig`, `uni/v1.zig`, `uci/v1.zig`, `upi/v1.zig`, `uconi/v1.zig`, `usvc/v1.zig`.

### Layer B — Hosted Service Runtime (`src/runtime/`)
- [`client.zig`](../src/runtime/client.zig): Async connection manager, correlation table (`Slot`), non-blocking `submit()`, `poll()`, `wait()` with deadline, completion-order `waitAny()`, and explicit `outcome_unknown` handling on disconnect.
- [`server.zig`](../src/runtime/server.zig): Compile-time polymorphic `Server(Service)` with bounded request queue, immediate `busy` backpressure, pre-dispatch `auth` handshake, and refcounted per-connection sessions.

### Layer C — Hosted Transports (`src/transports/`)
- [`local/local.zig`](../src/transports/local/local.zig): Unix domain sockets for low-overhead local IPC.
- [`tcp/tcp.zig`](../src/transports/tcp/tcp.zig): TCP streams with `TCP_NODELAY` for remote service communication.
- [`transport.zig`](../src/transports/transport.zig): Unified URI parsing (`unix:<path>#<id>`, `tcp:<host>:<port>#<id>`).

### Layer D — Services, Native Modules & Guest Apps (`src/services/`, `src/modules/`, `src/guest/`, `guests/ts/`)
- **Built-in Services**: `ramfs` (`UFSI v1` + `ramfs_kmod.zig`), `kvconfig` (`UCI v1` + `kvconfig_kmod.zig`), `uconi` (`UConI v1`, stdio or PL011 UART), and hosted `netd` (`UNI v1` TCP).
- **Native Modules**: Pure freestanding C99 reference module [`c_memfs.c`](../src/modules/c_memfs/c_memfs.c) implementing [`include/cellaris_kmod.h`](../include/cellaris_kmod.h) — builds both statically (`kmod://c-memfs`) and dynamically (`/c-memfs.cmod`).
- **Wasm Guests**: Zig apps (`cellsh.wasm`, `file-server.wasm`, `fs-reader.wasm`, `http-server.wasm`, `ufsi-app.wasm`, `uci-app.wasm`, `uti-app.wasm`, `upi-app.wasm`) and AssemblyScript/TypeScript (`guests/ts/`).

### Layer E — Sandboxed Wasm Runtime & UTI Scheduler (`src/exec/`)
- [`wasm/module.zig`](../src/exec/wasm/module.zig) & [`wasm/vm.zig`](../src/exec/wasm/vm.zig): Zero-WASI module loader/verifier, `"cellaris.manifest"` custom section extractor, and non-recursive resumable WebAssembly interpreter.
- [`host.zig`](../src/exec/host.zig): Engine-agnostic 9-call `"cellaris"` Host ABI with `CapTable`, named port lookup (`cap_port`), and strict guest memory bounds checking.
- [`scheduler.zig`](../src/exec/scheduler.zig): Fuel-preemptive single-threaded cooperative/preemptive goroutine scheduler with shadow stack recycling, CSP channels, atomic `select`, and Go-style deadlock detection.

### Layer F — Kernel Core, PAL & Bare-Metal `aarch64` (`src/kernel/`, `src/pal/`, `src/arch/aarch64/`)
- [`kernel/kernel.zig`](../src/kernel/kernel.zig): Single-loop `Kernel.step()` engine, unified service table, provider registry (`<proto>://default`, `<proto>://<service>/<port>`), `USVC v1` Wasm-to-Wasm IPC channels (`channel.zig`), per-service `QuotaAllocator` (`quota.zig`), and native module registry (`kmod_abi.zig`, `dyn_loader.zig`).
- [`arch/aarch64/`](../src/arch/aarch64/): Standalone `aarch64-freestanding-none` kernel with `boot.S` (EL1 MMU + vectors), PL011 UART0, ARM Generic Timer, 32 MiB coalescing `KernelHeap`, `PSCI_SYSTEM_OFF`, and custom ELF64 PIC `.cmod` loader (`elf_loader.zig`).
