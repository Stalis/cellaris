# Cellaris Bare-Metal `aarch64` Kernel (QEMU `virt` & Apple Silicon HVF)

Cellaris compiles to a standalone `aarch64-freestanding-none` ELF image (`zig-out/bin/cellaris-kernel.elf`) with **zero host OS dependencies**, booting directly into the sandboxed WebAssembly shell **`/cellsh.wasm`**.

## 1. Quick Start

```sh
# Build the bare-metal aarch64 kernel ELF (automatically builds & embeds Wasm guests)
zig build kernel

# Boot interactively in QEMU (TCG, works everywhere)
zig build run-qemu

# Boot with native Apple Silicon hardware virtualization (Hypervisor.framework)
zig build run-qemu -Dhvf=true

# Run the automated end-to-end QEMU smoke test (checks all services + 0 leaked bytes)
zig build test-qemu
zig build test-qemu -Dhvf=true
```

Typing `exit` in `cellaris>` cleanly tears down all running services (`Kernel.deinit()`), prints final heap telemetry (`heap used: 0 bytes`), and powers off QEMU via `PSCI_SYSTEM_OFF` (`hvc #0`, `x0 = 0x8400_0008`).

## 2. Boot & Memory Layout (`src/arch/aarch64/`)

| Component | File | Description |
|---|---|---|
| Linker script | `src/arch/aarch64/linker.ld` | Loads kernel at `0x4008_0000` (preserving DTB at `0x4000_0000`), reserves 256 KiB aligned stack, exposes `__heap_start`. |
| Boot & MMU | `src/arch/aarch64/boot.S` | Masks DAIF, enables FP/SIMD (`CPACR_EL1.FPEN`), zeros `.bss`, installs EL1 exception vectors (`VBAR_EL1`), enables 1 GiB identity-mapped L1 MMU (`0x0..0x4000_0000` Device-nGnRnE, `0x4000_0000..0x8000_0000` Normal WBWA Cacheable). |
| Serial console | `src/arch/aarch64/uart.zig` | Polled PL011 UART0 (`0x0900_0000`) exposed as `uconi_srv.CharDevice` to `ConsoleService`. |
| Timer | `src/arch/aarch64/timer.zig` | Monotonic clock via ARM Generic Timer (`CNTPCT_EL0` / `CNTFRQ_EL0`). |
| Kernel Heap | `src/arch/aarch64/heap.zig` | 32 MiB coalescing free-list `std.mem.Allocator` with arbitrary alignment and magic-tag corruption checks. |
| Power off | `src/arch/aarch64/psci.zig` | Clean `PSCI_SYSTEM_OFF` shutdown via `hvc #0`. |
| Kernel entry | `src/arch/aarch64/main.zig` | Initializes UART, timer, heap, `ConsoleService`, `Kernel`, installs embedded `.wasm` modules into `RamFs`, spawns `/cellsh.wasm`, and drives `Kernel.step()`. |

## 3. Single-Loop Cooperative / Fuel-Preemptive Kernel

Rather than creating OS threads or writing assembly `context_switch`, Cellaris runs all managed Wasm services on a single round-robin `Kernel.step()` loop:
- Each service runs inside its own `QuotaAllocator` memory budget (default `4 MiB`) and resumable non-recursive Wasm `Instance`.
- Each `Kernel.step()` advances every runnable service by 1 fuel quantum (`4096` Wasm instructions) and polls hardware UART input via `ConsoleService.pollInput()`.
- Built-in services live on `aarch64`: **`UFSI`** (`RamFs` with per-session HMAC capability enforcement), **`UCI`** (`KvConfig`), **`UTI`** (Go-style goroutines/channels/`select`), **`UPI`** (Kernel Service Manager), and **`UConI`** (PL011 UART console).
- **`UNI`** (networking) remains enabled on hosted builds (`cellaris-boot`) and disabled on bare-metal until `virtio-net` + TCP/IP is added.
