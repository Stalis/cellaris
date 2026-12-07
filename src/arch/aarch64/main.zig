//! Cellaris Bare-Metal `aarch64` Kernel Entry Point (QEMU `virt`).
//!
//! Boots directly from EL1 with ZERO host OS dependencies:
//!   1. Initializes PL011 UART0 (`0x0900_0000`) and ARM Generic Timer (`CNTPCT_EL0`).
//!   2. Initializes a 32 MiB coalescing `KernelHeap` at `__heap_start`.
//!   3. Starts the freestanding Cellaris `Kernel` Service Manager (`UFSI`, `UCI`, `UTI`, `UPI`, `UConI`).
//!   4. Installs embedded Wasm guest modules (`/cellsh.wasm`, `/ufsi-app.wasm`, `/uci-app.wasm`,
//!      `/uti-app.wasm`, `/upi-app.wasm`, `/rogue-app.wasm`) into kernel `RamFs`.
//!   5. Spawns `/cellsh.wasm` wired to PL011 UART via `UConI v1` and drives the single-loop
//!      `Kernel.step()` scheduler until the shell exits, then powers off cleanly via PSCI.
const std = @import("std");
const core = @import("kernel_core");
const auth = core.auth;
const uconi_srv = core.uconi_srv;
const kernel_mod = core.kernel;

const uart = @import("uart.zig");
const timer = @import("timer.zig");
const psci = @import("psci.zig");
const heap_mod = @import("heap.zig");

extern const __heap_start: u8;

const heap_size_bytes: usize = 32 * 1024 * 1024;

// Embedded freshly-built Wasm guest modules (provided by build.zig anonymous imports)
const cellsh_wasm = @embedFile("cellsh.wasm");
const ufsi_app_wasm = @embedFile("ufsi-app.wasm");
const uci_app_wasm = @embedFile("uci-app.wasm");
const uti_app_wasm = @embedFile("uti-app.wasm");
const upi_app_wasm = @embedFile("upi-app.wasm");
const rogue_app_wasm = @embedFile("rogue-app.wasm");
const file_server_wasm = @embedFile("file-server.wasm");
const fs_reader_wasm = @embedFile("fs-reader.wasm");
const c_memfs_cmod = @embedFile("c-memfs.cmod");

pub const panic = std.debug.FullPanic(kernelPanic);

fn kernelPanic(msg: []const u8, ret_addr: ?usize) noreturn {
    uart.writeAll("\n[CELLARIS KERNEL PANIC] ");
    uart.writeAll(msg);
    if (ret_addr) |ra| {
        uart.print(" (ret=0x{x})", .{ra});
    }
    uart.writeAll("\n");
    psci.systemOff();
}

export fn archExceptionHandler(kind: u64, esr: u64, elr: u64, far: u64) noreturn {
    uart.print(
        "\n[CELLARIS EXCEPTION] vec={d} ESR_EL1=0x{x} ELR_EL1=0x{x} FAR_EL1=0x{x}\n",
        .{ kind, esr, elr, far },
    );
    psci.systemOff();
}

export fn kmain() noreturn {
    uart.init();
    timer.init();

    const heap_base_addr = std.mem.alignForward(usize, @intFromPtr(&__heap_start), 16);
    const heap_ptr: [*]align(16) u8 = @ptrFromInt(heap_base_addr);
    var kheap = heap_mod.KernelHeap.init(heap_ptr[0..heap_size_bytes]);
    const gpa = kheap.allocator();

    uart.print(
        "========================================\n" ++
            " Cellaris Bare-Metal Kernel (aarch64-virt)\n" ++
            " Timer: {d} Hz | Heap: {d} MiB @ 0x{x}\n" ++
            "========================================\n",
        .{ timer.frequencyHz(), heap_size_bytes / (1024 * 1024), heap_base_addr },
    );

    bootAndRun(gpa, &kheap) catch |err| {
        uart.print("[kernel] fatal boot error: {s}\n", .{@errorName(err)});
    };

    uart.print(
        "[kernel] shutdown complete (heap used: {d} bytes, allocs={d}, frees={d})\n",
        .{ kheap.usedBytes(), kheap.alloc_count, kheap.free_count },
    );
    psci.systemOff();
}

fn bootAndRun(gpa: std.mem.Allocator, _: *heap_mod.KernelHeap) !void {
    const con = try uconi_srv.ConsoleService.initFreestanding(gpa, .{
        .char_device = uart.charDevice(),
    });
    defer con.deinit();

    const kern = try kernel_mod.Kernel.initFreestanding(gpa, .{
        .console = con,
        .clock = timer.clock(),
        .virtual_clock = false,
    });
    defer kern.deinit();

    // Populate RamFs with embedded Wasm service binaries
    const boot_modules = [_]struct { path: []const u8, bytes: []const u8 }{
        .{ .path = "/cellsh.wasm", .bytes = cellsh_wasm },
        .{ .path = "/ufsi-app.wasm", .bytes = ufsi_app_wasm },
        .{ .path = "/uci-app.wasm", .bytes = uci_app_wasm },
        .{ .path = "/uti-app.wasm", .bytes = uti_app_wasm },
        .{ .path = "/upi-app.wasm", .bytes = upi_app_wasm },
        .{ .path = "/rogue-app.wasm", .bytes = rogue_app_wasm },
        .{ .path = "/file-server.wasm", .bytes = file_server_wasm },
        .{ .path = "/fs-reader.wasm", .bytes = fs_reader_wasm },
        .{ .path = "/c-memfs.cmod", .bytes = c_memfs_cmod },
    };
    for (boot_modules) |m| {
        try kern.installModule(m.path, m.bytes);
    }

    try kern.seedConfig("system.arch", "aarch64");
    try kern.seedConfig("system.mode", "bare-metal");
    try kern.seedConfig("app_beta.secret", "kernel-protected-secret");

    // Pre-defined declarative service unit example (disabled by default; start via `svc start demo-go`)
    try kern.seedConfig("svc.demo-go.module", "/uti-app.wasm");
    try kern.seedConfig("svc.demo-go.kind", "oneshot");
    try kern.seedConfig("svc.demo-go.restart", "never");
    try kern.seedConfig("svc.demo-go.enabled", "false");

    const auto_started = try kern.startEnabledUnits();
    uart.print(
        "[kernel] installed {d} Wasm modules into RamFs (autostart units={d}); launching /cellsh.wasm...\n",
        .{ boot_modules.len, auto_started },
    );

    const cellsh_sid = try kern.spawnService(.{
        .kind = .daemon,
        .restart_policy = .never,
        .fuel = 0,
        .name = "cellsh",
        .module_path = "/cellsh.wasm",
        .grants = &.{
            .{ .interface = .uconi, .rights = auth.Rights.read_write, .scope = "*" },
            .{ .interface = .upi, .rights = auth.Rights.all, .scope = "*" },
            .{ .interface = .ufsi, .rights = auth.Rights.read_write, .scope = "*" },
            .{ .interface = .uci, .rights = auth.Rights.all, .scope = "*" },
        },
    });

    _ = try kern.waitService(cellsh_sid);
    kern.shutdown();
}
