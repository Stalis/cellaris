# Cellaris Documentation Index

Start here to navigate the technical specifications and architecture guides for **Cellaris**.

## Recommended Reading Order

1. **[Architecture Overview](architecture.md)** — Core philosophy, Layers A–F, freestanding vs. hosted split, and module dependency graph.
2. **[Binary Wire Format](wire-format.md)** — Fixed 40-byte little-endian `CLRS` envelope, message categories, framing constraints, and error codes.
3. **[UFSI v1 Specification](interfaces.md)** — Unified FileSystem Interface operations, opaque handles, and interface extensibility.
4. **[Internal Auth & UCI v1](auth-and-uci.md)** — HMAC-SHA256 capability tokens, fine-grained rights, and prefix-scoped KV configuration.
5. **[Sandboxed WebAssembly Runtime](wasm-runtime.md)** — Zero-WASI import whitelist, 9 `"cellaris"` host ABI calls, and fuel/memory isolation.
6. **[UTI v1 Goroutines & Scheduler](uti-goroutines.md)** — Resumable Wasm fibers, shadow stacks, CSP channels, atomic `select`, and deadlock detection.
7. **[UNI v1 & Wasm HTTP/1.1 Servers](uni-web-server.md)** — Async TCP networking in Zig and TypeScript (AssemblyScript) sandboxed guests.
8. **[Kernel Service Manager & UPI v1](kernel-upi.md)** — All 19 UPI opcodes, `cellsh.wasm`, embedded TOML manifests, named port wiring, `USVC v1` IPC, and `svc clone`.
9. **[Native Kernel Modules (`cellaris_kmod_v1`)](native-modules.md)** — Stable C99 ABI (`include/cellaris_kmod.h`), static `kmod://` built-ins, and dynamic `.cmod` loading on host & bare-metal `aarch64`.
10. **[Bare-Metal `aarch64` Kernel](bare-metal-aarch64.md)** — Bootloader, EL1 MMU, PL011 UART, ARM Generic Timer, coalescing `KernelHeap`, and QEMU/HVF workflow.
11. **[Current Limitations & Roadmap](limitations.md)** — Honest inventory of what is implemented today and planned next milestones.
