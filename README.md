# Cellaris

**A distributed, capability-based service operating system kernel** written in Zig — running both on **bare-metal `aarch64`** (QEMU `virt` / Apple Silicon HVF) and in **hosted mode** (macOS / Linux).

[![Zig](https://img.shields.io/badge/Zig-0.17%2B-f7a41d?logo=zig&logoColor=white)](https://ziglang.org/)
[![Arch](https://img.shields.io/badge/Bare--Metal-aarch64-007ec6)](docs/bare-metal-aarch64.md)
[![Guests](https://img.shields.io/badge/Guests-wasm32--freestanding-654ff0?logo=webassembly&logoColor=white)](docs/wasm-runtime.md)
[![Modules](https://img.shields.io/badge/Native%20Modules-C99%20%2F%20Zig%20%2F%20.cmod-4c1)](docs/native-modules.md)
[![License](https://img.shields.io/badge/License-BSD--3--Clause-blue.svg)](LICENSE)

---

## What Is Cellaris?

Cellaris treats **every OS facility and every user process as a typed, capability-secured service** communicating over one unified asynchronous message protocol (`CLRS` wire envelope). There is no POSIX layer, no WASI, no separate `initd`/`systemd`, and no ambient authority:

- **Zero-Syscall WebAssembly Guests**: Userland applications compile to `wasm32-freestanding` (from Zig, AssemblyScript/TypeScript, or any Wasm language) and may import **only 9 host functions** from `"cellaris"`. Modules importing WASI or `env` are rejected before a single instruction runs.
- **The Kernel Is the Service Manager (`UPI v1`)**: Built-in kernel facilities, oneshot jobs, and supervised daemons all live in one unified service table managed via `cellsh.wasm` (`svc register`, `svc bind`, `svc config`, `svc clone`, `svc start/stop/restart`, `svc providers`, `svc load/unload`).
- **Declarative Embedded Manifests & Named Ports**: Every service binary carries a UTF-8 TOML manifest in its header (`"cellaris.manifest"` Wasm custom section or `.cellaris.manifest` ELF/Mach-O section) declaring `[[provides]]` ports and `[[depends]]` ports with fine-grained capability rights (`ufsi:Read`, `ufsi:Append`, `uni:TcpServe`, etc.). A single service can bind multiple independent instances of the same protocol (e.g., `default` and `logs` volumes) and clone itself into new isolated instances with `svc clone`.
- **Dual Execution Model — Wasm + Native Kernel Modules**: Run untrusted multi-tenant apps inside fuel-preemptive Wasm sandboxes with Go-style goroutines (`UTI v1`) and `QuotaAllocator` budgets, OR run trusted drivers, filesystems, and network stacks at native speed via the stable C ABI (`include/cellaris_kmod.h`) as static `kmod://` built-ins or dynamically loaded `.cmod` binaries (`std.DynLib` on host, custom `aarch64` ELF64 PIC loader on bare-metal).
- **Bare-Metal `aarch64` Ready**: Boots directly into `cellsh.wasm` on `qemu-system-aarch64` (TCG and Apple Silicon HVF) with identity-mapped EL1 MMU, PL011 UART console, ARM Generic Timer, coalescing `KernelHeap`, dynamic `.cmod` loading, and verified **0-byte heap leak** shutdown via `PSCI_SYSTEM_OFF`.

---

## Quick Start

### Prerequisites

- **Zig `0.17.0+`** (tested with `0.17.1`)
- **QEMU (`qemu-system-aarch64`)** + **Python 3** — optional, for bare-metal `aarch64` boot and `zig build test-qemu`
- **Bun** — optional, only for rebuilding the TypeScript/AssemblyScript guest in `guests/ts/`

### 1. Hosted Interactive Boot (`cellaris-boot`)

```sh
zig build
./zig-out/bin/cellaris-boot
```

### 2. Bare-Metal `aarch64` Boot in QEMU

```sh
# Build bare-metal kernel ELF + embedded Wasm/cmod initrd modules
zig build kernel

# Boot interactively in QEMU (TCG — works on any host OS/CPU)
zig build run-qemu

# Or use native Apple Silicon Hypervisor.framework acceleration on macOS
zig build run-qemu -Dhvf=true
```

### 3. Try Multi-Instance Services, Cloning & Native Modules in `cellsh>`

Once at the `cellaris>` prompt (either hosted or bare-metal `aarch64`):

```text
cellaris> write /hello.txt Hello from Cellaris!

# Register, bind a separate audit volume, configure, and start a Wasm UFSI provider in one command
cellaris> svc volume create logs1
cellaris> svc volume create logs2
cellaris> svc register file-server.wasm --name fs1 --bind logs=ufsi://logs1 --set log_file=/a1.log --start

# Clone fs1 into an independent second instance with its own log volume & config (auto-starts)
cellaris> svc clone fs1 fs2 --bind logs=ufsi://logs2 --set log_file=/a2.log
cellaris> svc providers

# Read /hello.txt through fs2's Wasm-to-Wasm USVC IPC channel
cellaris> svc register fs-reader.wasm --name rdr --bind default=ufsi://fs2/output --set path=/hello.txt --start

# Dynamically load a pure freestanding C99 native kernel module (.cmod)
cellaris> svc inspect /c-memfs.cmod
cellaris> svc load /c-memfs.cmod --as cmem
cellaris> svc register /c-memfs.cmod --name native-fs --start
cellaris> svc clone native-fs native-fs-2
cellaris> svc providers
cellaris> exit
```

Typing `exit` cleanly stops all running daemons, releases all memory (printing `heap used: 0 bytes` on bare-metal), and powers down cleanly.

---

## Architecture & Dependency Diagrams

### 1. Layered Architecture & Module Dependencies

Cellaris keeps a strict freestanding boundary: `src/kernel_root.zig` compiles with zero OS/POSIX/socket dependencies for bare-metal `aarch64`, while `src/root.zig` layers hosted networking (`UNI v1`) and Unix/TCP client-server transports on top of the exact same protocols and kernel core.

```mermaid
flowchart TB
  subgraph Entry["Boot & Entry Points"]
    AARCH64["Bare-Metal aarch64 Kernel<br/>src/arch/aarch64/ (boot.S, MMU, UART, heap, ELF loader)"]
    HOSTBOOT["Hosted Kernel Launcher<br/>src/demos/cellaris_boot.zig"]
    DEMOS["Standalone Demos & CLI<br/>cellaris-exec, ramfs-server, config-server, ufsi-demo"]
  end

  subgraph Core["Freestanding Core (src/kernel_root.zig)"]
    KERN["Kernel Service Manager & Provider Registry<br/>src/kernel/kernel.zig, channel.zig, quota.zig, initrd.zig"]
    EXEC["Wasm VM, Host ABI (9 calls) & UTI Scheduler<br/>src/exec/wasm/, host.zig, scheduler.zig"]
    KMOD["Native Module ABI & Dynamic Loaders<br/>src/kernel/kmod_abi.zig, dyn_loader.zig, elf_loader.zig"]
    SVCS["Built-in Services & Native Modules<br/>RamFs, KvConfig, UConI, C99 c_memfs"]
    PROTO["Layer A: Wire Framing, Auth, Manifests & Protocols<br/>src/protocols/ (ufsi, uti, uni, uci, upi, uconi, usvc)"]
    PAL["Platform Abstraction Layer<br/>src/pal/pal.zig"]
  end

  subgraph Hosted["Hosted-Only Extensions (src/root.zig)"]
    NETD["NetService (UNI v1 TCP)<br/>src/services/netd/"]
    RT["Async Client / Server Runtime<br/>src/runtime/ (Layer B)"]
    TR["Transports: Unix Socket & TCP<br/>src/transports/ (Layer C)"]
  end

  AARCH64 --> KERN
  HOSTBOOT --> KERN
  HOSTBOOT --> NETD
  DEMOS --> EXEC
  DEMOS --> RT

  KERN --> EXEC
  KERN --> KMOD
  KERN --> SVCS
  KERN --> PROTO
  EXEC --> PROTO
  KMOD --> PROTO
  SVCS --> PROTO
  NETD --> PROTO
  RT --> TR
  RT --> PROTO
  KERN --> PAL
  EXEC --> PAL
  SVCS --> PAL
```

### 2. Dual Execution Model: Wasm Sandboxes vs. Native Kernel Modules

Both sandboxed WebAssembly modules and native C/Zig/Rust kernel modules conform to the **same declarative manifest contract** and register into the **same provider and capability wiring tables**. Consumers never need to know whether `ufsi://my-fs/output` is served by Wasm, a static `kmod://` built-in, or a dynamically loaded `.cmod`.

```mermaid
flowchart LR
  subgraph WasmSide["Sandboxed Userland (.wasm)"]
    ZIGW["Zig Guests<br/>src/guest/apps/*.zig"]
    TSW["AssemblyScript Guests<br/>guests/ts/assembly/*.ts"]
    WVM["Resumable Wasm VM<br/>+ Fuel Preemption<br/>+ UTI Goroutines<br/>+ QuotaAllocator"]
    WABI["9 'cellaris' Hostcalls<br/>+ USVC v1 IPC"]
    ZIGW --> WVM
    TSW --> WVM
    WVM --> WABI
  end

  subgraph NativeSide["Native Kernel Modules (kmod:// & .cmod)"]
    STATIC["Static Built-ins<br/>kmod://ramfs, kmod://kvconfig,<br/>kmod://c-memfs"]
    DYN["Dynamic .cmod Binaries<br/>Host: std.DynLib (dlopen)<br/>Bare-Metal: aarch64 ELF64 PIC Loader"]
    CABI["cellaris_kmod_v1 C ABI<br/>include/cellaris_kmod.h<br/>(QuotaAllocator + Scoped CapIds)"]
    STATIC --> CABI
    DYN --> CABI
  end

  subgraph Unified["Unified Kernel Registry (src/kernel/kernel.zig)"]
    MAN["TOML Manifest Parser<br/>provides / depends / rights"]
    PROV["Provider Registry<br/>ufsi://default, ufsi://svc/port, ..."]
    CAPS["HMAC-SHA256 Capabilities<br/>& Named Port Router"]
    MAN --> PROV
    MAN --> CAPS
  end

  WABI <--> Unified
  CABI <--> Unified
```

### 3. Multi-Instance Wiring, Cloning & Wasm-to-Wasm IPC Flow

Example runtime sequence when `cellsh.wasm` registers `file-server.wasm` (`fs1`), clones it into `fs2` with its own isolated audit volume (`ufsi://logs2`), and runs `fs-reader.wasm` against `ufsi://fs2/output`:

```mermaid
sequenceDiagram
  autonumber
  participant SH as cellsh.wasm
  participant K as Kernel (UPI v1 + Router)
  participant FS2 as fs2 (file-server.wasm)
  participant DEF as ufsi://default (RamFs)
  participant LOG2 as ufsi://logs2 (RamFs)
  participant RDR as rdr (fs-reader.wasm)

  SH->>K: UPI.CLONE_UNIT(src="fs1", new="fs2")
  Note over K: Deep-copies bindings & fs1.* UCI keys,<br/>registers independent ufsi://fs2/output
  SH->>K: UPI.BIND(fs2, port="logs", uri="ufsi://logs2")
  SH->>K: UCI.SET("fs2.log_file", "/a2.log")
  SH->>K: UPI.START_UNIT("fs2")
  K->>FS2: Spawn Wasm fiber + grant default, logs, output (USVC)
  FS2->>LOG2: UFSI.WRITE(/a2.log, "START file-server")

  SH->>K: UPI.REGISTER + BIND(rdr.default -> ufsi://fs2/output) + START
  RDR->>K: UFSI.READ(/hello.txt) on cap("default")
  K->>FS2: USVC.RECV(opcode=READ, rights=rl, payload)
  FS2->>DEF: UFSI.READ(/hello.txt) on cap("default")
  DEF-->>FS2: "Hello from Cellaris!"
  FS2->>LOG2: UFSI.WRITE(/a2.log, "OPEN/READ /hello.txt")
  FS2->>K: USVC.REPLY_OK("Hello from Cellaris!")
  K-->>RDR: UFSI Completion ("Hello from Cellaris!")
```

### 4. Build & Target Dependency Pipeline

```mermaid
flowchart LR
  subgraph Sources["Source Trees"]
    SRC["src/ (Zig Core, Services, Wasm VM, Arch)"]
    CMOD_SRC["src/modules/c_memfs/c_memfs.c<br/>+ include/cellaris_kmod.h"]
    GUEST_SRC["src/guest/apps/*.zig + *.toml"]
    TS_SRC["guests/ts/assembly/*.ts + manifest.toml"]
  end

  EMBED["embed-manifest tool<br/>(validates TOML -> Wasm custom section)"]

  subgraph HostBuild["zig build (Host Artifacts)"]
    HOST_BINS["cellaris-boot, cellaris-exec,<br/>ramfs-server, config-server, ufsi-demo"]
    WASM_OUT["cellsh.wasm, file-server.wasm,<br/>fs-reader.wasm, http-server.wasm, ..."]
    HOST_CMOD["c-memfs.cmod (host dynamic lib)"]
  end

  subgraph BareBuild["zig build kernel (aarch64-freestanding)"]
    ARM_CMOD["c-memfs-aarch64.cmod (ELF64 PIC, zero libc)"]
    KERNEL_ELF["zig-out/bin/cellaris-kernel.elf<br/>(embeds .wasm & .cmod initrd)"]
  end

  subgraph Verify["Verification Targets"]
    TWASM["zig build test-wasm (sandbox-safe)"]
    TALL["zig build test (full unit + socket integration)"]
    TQEMU["zig build test-qemu [-Dhvf=true]<br/>(QEMU aarch64 smoke + 0-byte leak check)"]
  end

  GUEST_SRC --> EMBED --> WASM_OUT
  SRC --> HOST_BINS
  CMOD_SRC --> HOST_CMOD
  CMOD_SRC --> ARM_CMOD
  TS_SRC -- "bun run --cwd guests/ts build<br/>(+ embed-manifest.mjs)" --> TS_WASM["ts-http-server.wasm"]

  SRC --> KERNEL_ELF
  WASM_OUT --> KERNEL_ELF
  ARM_CMOD --> KERNEL_ELF

  HOST_BINS --> TALL
  WASM_OUT --> TWASM
  HOST_CMOD --> TWASM
  ARM_CMOD --> TWASM
  KERNEL_ELF --> TQEMU
```

---

## Unified Protocol & Interface Matrix

All interfaces share the same 40-byte little-endian `CLRS` binary frame (`src/protocols/core/wire.zig`) and HMAC-SHA256 capability model (`src/protocols/core/auth.zig`):

| ID | Interface | Purpose | Hosted | Bare-Metal `aarch64` | Protocol Source | Specification |
|---:|---|---|:-:|:-:|---|---|
| `0` | **Auth** | HMAC-SHA256 session handshake & capability verification | Yes | Yes | [`src/protocols/core/auth.zig`](src/protocols/core/auth.zig) | [auth-and-uci.md](docs/auth-and-uci.md) |
| `1` | **UFSI v1** | Async filesystem (`OPEN`, `READ`, `WRITE`, `CLOSE`, `STAT`, `LIST`, `REMOVE`, `RENAME`) | Yes | Yes | [`src/protocols/ufsi/v1.zig`](src/protocols/ufsi/v1.zig) | [interfaces.md](docs/interfaces.md) |
| `2` | **UTI v1** | Go-style goroutines, `SLEEP`, `JOIN`, CSP channels, atomic `SELECT` | Yes | Yes | [`src/protocols/uti/v1.zig`](src/protocols/uti/v1.zig) | [uti-goroutines.md](docs/uti-goroutines.md) |
| `3` | **UMI** | Unified Memory Interface *(reserved for future use)* | Reserved | Reserved | [`src/protocols/core/wire.zig`](src/protocols/core/wire.zig) | [limitations.md](docs/limitations.md) |
| `4` | **UNI v1** | Scope-authorized async TCP sockets (`LISTEN`, `ACCEPT`, `RECV`, `SEND`, `CLOSE`) | Yes | Planned | [`src/protocols/uni/v1.zig`](src/protocols/uni/v1.zig) | [uni-web-server.md](docs/uni-web-server.md) |
| `5` | **UCI v1** | Prefix-scoped KV configuration (`GET`, `SET`, `DELETE`, `LIST`, `WHOAMI`) | Yes | Yes | [`src/protocols/uci/v1.zig`](src/protocols/uci/v1.zig) | [auth-and-uci.md](docs/auth-and-uci.md) |
| `6` | **UPI v1** | Kernel Service Manager (19 opcodes: spawn, lifecycle, manifests, ports, clone, kmod load/unload) | Yes | Yes | [`src/protocols/upi/v1.zig`](src/protocols/upi/v1.zig) | [kernel-upi.md](docs/kernel-upi.md) |
| `7` | **UConI v1** | Capability-scoped terminal I/O (`WRITE`, `READ_LINE`) over stdio or PL011 UART | Yes | Yes | [`src/protocols/uconi/v1.zig`](src/protocols/uconi/v1.zig) | [kernel-upi.md](docs/kernel-upi.md) |
| `8` | **USVC v1** | User-space Wasm provider server port (`RECV`, `REPLY_OK`, `REPLY_ERR`) | Yes | Yes | [`src/protocols/usvc/v1.zig`](src/protocols/usvc/v1.zig) | [kernel-upi.md](docs/kernel-upi.md) |

---

## Repository Map

```text
cellaris/
├── build.zig                    # Master build graph: host, wasm32 guests, .cmod, aarch64 kernel, tests
├── build.zig.zon                # Zig package manifest
├── include/
│   └── cellaris_kmod.h          # Stable C99 ABI for native kernel modules (cellaris_kmod_v1)
├── src/
│   ├── root.zig                 # Hosted library root (includes sockets, runtime, netd)
│   ├── kernel_root.zig          # Freestanding kernel root (zero OS/POSIX/socket dependencies)
│   ├── pal/                     # Platform Abstraction Layer (clock, locks, hosted vs bare-metal)
│   ├── protocols/               # Layer A: CLRS wire framing, auth, TOML manifests, UFSI/UTI/UNI/UCI/UPI/UConI/USVC
│   ├── runtime/                 # Layer B: Hosted async client/server runtime & bounded worker queues
│   ├── transports/              # Layer C: Unix domain socket & TCP transports
│   ├── services/                # Built-in services: ramfs (+kmod), kvconfig (+kmod), netd, uconi
│   ├── modules/c_memfs/         # Reference pure freestanding C99 native module (static & dynamic .cmod)
│   ├── exec/                    # Layer E: Resumable Wasm VM, 9-call Host ABI, fuel-preemptive UTI scheduler
│   ├── kernel/                  # Kernel Service Manager, USVC channels, QuotaAllocator, initrd, kmod & DynLib loader
│   ├── arch/aarch64/            # Bare-metal aarch64 boot.S, linker.ld, MMU, PL011 UART, timer, heap, PSCI, ELF64 PIC loader
│   ├── guest/                   # Zig Wasm Guest SDK (cellaris.zig) & apps (cellsh, file_server, fs_reader, http_server, ...)
│   ├── clients/                 # Hosted Zig UFSI & UCI network clients
│   ├── demos/                   # Standalone executables: cellaris-boot, cellaris-exec, ramfs-server, config-server, ufsi-demo
│   └── tools/                   # Build-time embed-manifest utility (embeds validated TOML into Wasm custom section)
├── guests/ts/                   # AssemblyScript (TypeScript -> Wasm) SDK & HTTP/1.1 server (built with Bun)
├── tests/                       # Unit, protocol, auth, runtime, Wasm, UTI, kernel, integration, and QEMU smoke tests
├── scripts/run_demos.sh         # Multi-process Unix socket & TCP UFSI demo runner
└── docs/                        # Detailed specifications & design documents (see docs/README.md)
```

---

## Build, Test & Demo Commands

| Command | What It Does |
|---|---|
| `zig build` | Builds all host binaries, freestanding `.wasm` guests (with embedded manifests), and `.cmod` native modules |
| `zig build kernel` | Cross-compiles bare-metal `zig-out/bin/cellaris-kernel.elf` for `aarch64-freestanding-none` |
| `zig build run-qemu` | Boots `cellaris-kernel.elf` interactively in QEMU (`virt`, TCG) |
| `zig build run-qemu -Dhvf=true` | Boots `cellaris-kernel.elf` interactively with Apple Silicon Hypervisor.framework |
| `zig build test-wasm` | Runs Wasm, Auth, UCI, UTI, Native Module, and Kernel UPI tests (no host sockets required) |
| `zig build test` | Runs the complete unit, protocol, runtime, Wasm, kernel, and multi-process socket integration test suite |
| `zig build test-qemu` | Runs automated end-to-end bare-metal `aarch64` QEMU smoke test (verifies `heap used: 0 bytes`) |
| `zig build test-qemu -Dhvf=true` | Same automated QEMU smoke test accelerated with macOS HVF |
| `./scripts/run_demos.sh` | Runs multi-process Unix socket, TCP loopback, and concurrent out-of-order UFSI demos |
| `bun install --cwd guests/ts && bun run --cwd guests/ts build` | Compiles the AssemblyScript HTTP/1.1 server and embeds `guests/ts/manifest.toml` (`guests/ts/build/ts-http-server.wasm`) |

---

## Documentation

Browse the full specification suite starting from [`docs/README.md`](docs/README.md):

- [Architecture Overview](docs/architecture.md) — Layers A–F, freestanding vs. hosted split, and dependency boundaries
- [Binary Wire Format](docs/wire-format.md) — 40-byte `CLRS` header, categories, framing rules, and error codes
- [UFSI v1 Specification](docs/interfaces.md) — Async filesystem operations, handles, and extensibility model
- [Internal Auth & UCI v1](docs/auth-and-uci.md) — HMAC-SHA256 capability tokens and prefix-scoped KV config
- [Sandboxed WebAssembly Runtime](docs/wasm-runtime.md) — Zero-WASI import whitelist, 9 host ABI calls, and fuel/memory limits
- [UTI v1 Goroutines & Scheduler](docs/uti-goroutines.md) — Resumable Wasm fibers, channels, `select`, and deadlock detection
- [UNI v1 & Wasm HTTP/1.1 Servers](docs/uni-web-server.md) — Async TCP networking in Zig & TypeScript/AssemblyScript guests
- [Kernel Service Manager & UPI v1](docs/kernel-upi.md) — All 19 UPI opcodes, manifests, named port wiring, `svc clone`, and `cellsh`
- [Native Kernel Modules (`cellaris_kmod_v1`)](docs/native-modules.md) — Stable C99 ABI, static `kmod://`, and dynamic `.cmod` loaders
- [Bare-Metal `aarch64` Kernel](docs/bare-metal-aarch64.md) — Boot sequence, MMU, PL011 UART, `KernelHeap`, and QEMU/HVF
- [Current Limitations & Roadmap](docs/limitations.md) — Implemented scope vs. planned milestones

---

## License

Cellaris is licensed under the **BSD 3-Clause License**. See [`LICENSE`](LICENSE) for full details.
