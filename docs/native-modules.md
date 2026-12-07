# Cellaris Native Kernel Modules (`cellaris_kmod_v1` & `.cmod`)

Cellaris unifies native system services and sandboxed WebAssembly services under **one declarative contract**: embedded UTF-8 TOML manifests, named `[[provides]]` / `[[depends]]` ports, fine-grained capability enforcement, and `svc register` / `svc bind` / `svc config` / `svc start`.

## 1. Architecture: Zero Duality

Every service instance in `Kernel` comes from either:
- **Sandboxed Wasm Module (`.wasm`)** — untrusted / multi-tenant, memory-isolated, fuel-preempted, communicates via 9 `"cellaris"` hostcalls and `USVC v1` IPC.
- **Native Kernel Module (`kmod://...` static or `.cmod` dynamic)** — written in **C, C++, Rust, or Zig**, runs at full native speed with zero-copy request handling (`handle_request`) and cooperative `Kernel.step()` ticking, while still obeying the capability model (every instance receives a `QuotaAllocator`-enforced `CellarisHostApi` vtable and ONLY its explicitly bound `CapId`s — never a raw `*Kernel` pointer).

Built-in system facilities (`kmod://ramfs`, `kmod://kvconfig`) and native ports (`kmod://c-memfs`) are registered in the same unified module registry, so any number of independent instances can be created:

```text
cellaris> svc modules
cellaris> svc register kmod://ramfs --name logs
cellaris> svc start logs
```

(`svc volume create <name>` is kept as a convenience alias for registering & starting `kmod://ramfs`.)

## 2. Stable C ABI (`include/cellaris_kmod.h`)

A native module includes [`include/cellaris_kmod.h`](../include/cellaris_kmod.h) and exports a single entry point:

```c
CELLARIS_EXPORT const CellarisModuleDesc *cellaris_module_v1(void);
```

And places its UTF-8 TOML manifest in `CELLARIS_MANIFEST_SECTION` (`.cellaris.manifest` on ELF64, `__DATA,__clrs_man` on Mach-O) so `svc inspect /module.cmod` can read and validate the manifest **before** loading or executing any code.

See [`src/modules/c_memfs/c_memfs.c`](../src/modules/c_memfs/c_memfs.c) for a complete freestanding C99 example (zero libc dependencies) that compiles both statically (`kmod://c-memfs`) and dynamically (`/c-memfs.cmod`).

## 3. Dynamic `.cmod` Loading (Host & Bare-Metal `aarch64`)

- **Bare-metal `aarch64` (`src/arch/aarch64/elf_loader.zig`)**:
  - Reads `.cmod` (PIC ELF64 `ET_DYN`, `EM_AARCH64`, zero external symbols) directly from UFSI.
  - Validates ELF64 headers, `PT_LOAD` bounds, and relocations (`R_AARCH64_RELATIVE`, internal `ABS64`/`GLOB_DAT`/`JUMP_SLOT`; strictly rejects unresolved external symbols).
  - Maps segments into 4 KiB-aligned `KernelHeap` memory, applies relocations, performs ARMv8-A cache maintenance (`dc cvau` → `dsb ish` → `ic ivau` → `dsb ish` → `isb`), and invokes `cellaris_module_v1()`.
  - Tracks live instance `refcount`; `svc unload <name>` refuses with `busy` while active services use the module and reclaims 100% of `KernelHeap` memory once stopped.
- **Hosted OS (`src/kernel/dyn_loader.zig`)**:
  - Stages `.cmod` bytes from UFSI to a temporary file and loads via `std.DynLib.open` (`dlopen`), closing and unlinking on `svc unload`.

## 4. Shell Workflow (`cellsh.wasm`)

```text
cellaris> svc modules
cellaris> svc inspect /c-memfs.cmod
cellaris> svc load /c-memfs.cmod --as dyn-cmem
cellaris> svc register /c-memfs.cmod --name native-c-fs
cellaris> svc start native-c-fs
cellaris> svc providers
cellaris> svc register fs-reader.wasm --name reader
cellaris> svc bind reader default ufsi://native-c-fs/output
cellaris> svc start reader
cellaris> svc stop native-c-fs
cellaris> svc unload dyn-cmem
```

## 5. Security Note

Native modules currently execute in `EL1` (shared kernel address space) for zero-copy performance — intended for trusted drivers, filesystems, and network stacks (`virtio-net`, `lwIP`/`smoltcp`, `FAT32`, `SQLite`). Dynamic loading can be disabled via `KernelOptions.allow_dynamic_native_modules = false`. Untrusted applications should continue using sandboxed `.wasm` modules.
