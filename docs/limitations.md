# Cellaris Implementation Status, Limitations & Roadmap

## 1. Implemented Today

1. **Core Wire Protocol & Framing (`CLRS` v1)**: Fixed 40-byte little-endian header, canonical decoders, bounded payloads up to 64 KiB, and structured error codes across in-kernel channels, Unix domain sockets, and TCP.
2. **Cryptographic Internal Authorization**: HMAC-SHA256 signed capability tokens (`auth.Token`), constant-time verification, namespace scopes (`app_alpha.`, `tcp:127.0.0.1:8080`, `*`), and fine-grained capability rights (`ufsi:Read`, `ufsi:Append`, `ufsi:Traverse`, `uni:TcpServe`, etc.).
3. **Eight Active Unified Protocols**:
   - `auth (0)` — session authentication handshake
   - `ufsi (1)` — async filesystem (`OPEN`, `READ`, `WRITE`, `CLOSE`, `STAT`, `LIST`, `REMOVE`, `RENAME`)
   - `uti (2)` — Go-style goroutines, `SLEEP`, `JOIN`, CSP channels, atomic `SELECT`, deadlock detection
   - `uni (4)` — scope-authorized async TCP sockets (hosted mode)
   - `uci (5)` — prefix-scoped key-value configuration
   - `upi (6)` — Kernel Service Manager (19 opcodes, `svc` lifecycle, manifests, port wiring, cloning, kmod loading)
   - `uconi (7)` — capability-scoped console I/O (stdio and bare-metal PL011 UART0)
   - `usvc (8)` — user-space Wasm provider server port for Wasm-to-Wasm IPC
4. **Zero-WASI WebAssembly Sandbox & Multi-Language Guests**:
   - Non-recursive resumable Wasm VM with strict 9-call `"cellaris"` import whitelist, fuel preemption, and `QuotaAllocator` memory budgets.
   - Guest SDKs and working services in both **Zig** and **TypeScript (AssemblyScript)**.
5. **Declarative Embedded Manifests, Named Ports & Multi-Instance Cloning**:
   - Compile-time validated UTF-8 TOML manifests embedded directly in `.wasm` (`"cellaris.manifest"`) and `.cmod` (`.cellaris.manifest` / `__clrs_man`) binaries.
   - Multiple independent providers of the same protocol, named port discovery (`cap_port`), `svc register --bind --set --start`, and `svc clone` with deep-copied bindings and UCI configuration.
6. **Native Kernel Modules (`cellaris_kmod_v1` & `.cmod`)**:
   - Stable C99 ABI (`include/cellaris_kmod.h`) unified with the manifest & capability registry.
   - Static built-ins (`kmod://ramfs`, `kmod://kvconfig`, `kmod://c-memfs`) and dynamic `.cmod` loading on both host (`std.DynLib`) and bare-metal `aarch64` (custom ELF64 PIC loader with ARMv8-A `dc cvau`/`ic ivau` cache maintenance and refcounted safe unload).
7. **Bare-Metal `aarch64` Boot (QEMU `virt` & Apple Silicon HVF)**:
   - Standalone `cellaris-kernel.elf` booting directly into `/cellsh.wasm` with EL1 MMU, PL011 UART, ARM Generic Timer, coalescing `KernelHeap`, and automated smoke tests verifying **`heap used: 0 bytes`** on shutdown.

---

## 2. Current Limitations & Roadmap

### 1. Bare-Metal Networking (`UNI v1` on `aarch64`)
- `UNI v1` currently runs in hosted mode (`NetService` over OS sockets).
- **Planned**: Implement a native `virtio-net` + TCP/IP stack (e.g., `lwIP` or `smoltcp`) as a Cellaris native kernel module (`.cmod` / `kmod://`) exposing `uni://default` on bare-metal `aarch64`.

### 2. Native Module Privilege Isolation
- Native `.cmod` / `kmod://` modules currently execute in `EL1` (shared kernel address space) for zero-copy performance, constrained cooperatively via `QuotaAllocator` and scoped `CapId`s.
- **Planned**: Keep `EL1` for trusted core drivers, and explore `EL0` address-space isolation or Wasm Component Model / SFI sandboxing for untrusted third-party drivers.

### 3. Transport Encryption & Distributed Clustering
- Hosted TCP transport carries unencrypted `CLRS` frames (default binds to `127.0.0.1`). Production cross-host deployments need TLS 1.3 or WireGuard transport encapsulation.
- No distributed consensus (Raft/Paxos), cross-node capability delegation, or replicated storage yet.

### 4. Filesystem & Memory Interfaces
- `UFSI v1` currently uses a flat path namespace (`/filename`) backed by in-memory `RamFs` (ephemeral across reboots).
- **Planned**: Hierarchical directories, persistent block storage driver (`virtio-blk` + filesystem `.cmod`), **`UMI v1`** (`InterfaceId.umi = 3`), and zero-copy `DataRefKind` transfers (shared memory / page-grant descriptors instead of inline payloads).

### 5. Multi-Core SMP Scheduling
- `Kernel.step()` and the UTI scheduler currently run deterministically on a single core (`M=1:N`).
- **Planned**: Multi-core `M:N` work-stealing across secondary `aarch64` cores booted via `PSCI_CPU_ON`.
