//! Sandboxed Cellaris Wasm Service Orchestrator (`upi-app.wasm`).
//!
//! Runs inside the Wasm sandbox with ONLY a `UPI v1` capability and proves
//! Wasm-spawning-Wasm through the Cellaris Kernel Service Manager:
//!   1. Lists built-in kernel services (`kernel.ufsi`, `kernel.uci`, `kernel.uni`, `kernel.upi`).
//!   2. Spawns `/ufsi-app.wasm`, `/uci-app.wasm`, and `/uti-app.wasm` as `oneshot`
//!      services with strictly attenuated capabilities, awaits them via `UPI.WAIT`,
//!      and inspects logs via `UPI.LOGS`.
//!   3. Attempts to spawn `/rogue-app.wasm` (WASI bypass) and verifies the kernel
//!      rejects it (`state == .failed`).
const std = @import("std");
const cellaris = @import("cellaris_guest");
const upi = cellaris.upi;
const auth = cellaris.auth;

export fn _start() callconv(.c) i32 {
    run() catch |err| {
        cellaris.logFmt("upi-app error: {s}", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn run() !void {
    cellaris.logStr("UPI Wasm orchestrator starting...");
    const proc = cellaris.UpiClient.discover() orelse {
        cellaris.logStr("No UPI v1 capability granted!");
        return error.AbiFailed;
    };

    // 1. Verify built-in kernel services are registered
    var list_buf: [4096]u8 = undefined;
    const init_list = try proc.list(&list_buf);
    if (init_list.count < 4) return error.ProtocolError;
    cellaris.logFmt("1. Kernel service table has {d} entries on boot", .{init_list.count});

    // 2. Spawn ufsi-app as oneshot with UFSI grant only
    const ufsi_sid = try proc.spawn(.{
        .kind = .oneshot,
        .name = "job_ufsi",
        .module_path = "/ufsi-app.wasm",
        .grants = &.{
            .{ .interface = .ufsi, .rights = auth.Rights.read_write, .scope = "*" },
        },
    });
    const ufsi_res = try proc.wait(ufsi_sid);
    if (ufsi_res.state != .exited or ufsi_res.exit_code != 0) return error.ServiceFailed;

    var log_buf: [2048]u8 = undefined;
    const ufsi_logs = try proc.logs(ufsi_sid, 0, &log_buf);
    if (std.mem.indexOf(u8, ufsi_logs.data, "Wasm guest completed successfully!") == null) {
        return error.ProtocolError;
    }
    cellaris.logFmt("2. job_ufsi (sid={d}) exited=0, logs={d}B", .{ ufsi_sid, ufsi_logs.total_len });

    // 3. Spawn uci-app as oneshot with scoped UCI grant ("app_alpha.")
    const uci_sid = try proc.spawn(.{
        .kind = .oneshot,
        .name = "app_alpha",
        .module_path = "/uci-app.wasm",
        .grants = &.{
            .{ .interface = .uci, .rights = auth.Rights.read_write, .scope = "app_alpha." },
        },
    });
    const uci_res = try proc.wait(uci_sid);
    if (uci_res.state != .exited or uci_res.exit_code != 0) return error.ServiceFailed;
    cellaris.logFmt("3. app_alpha UCI service (sid={d}) exited=0", .{uci_sid});

    // 4. Spawn uti-app as oneshot with ZERO external grants (built-in UTI goroutines only)
    const uti_sid = try proc.spawn(.{
        .kind = .oneshot,
        .name = "job_uti",
        .module_path = "/uti-app.wasm",
        .grants = &.{},
    });
    const uti_res = try proc.wait(uti_sid);
    if (uti_res.state != .exited or uti_res.exit_code != 0 or uti_res.goroutines != 8) {
        return error.ServiceFailed;
    }
    cellaris.logFmt("4. job_uti goroutine service (sid={d}) exited=0, goroutines={d}", .{ uti_sid, uti_res.goroutines });

    // 5. Spawn rogue WASI module -> kernel MUST reject it cleanly (state = failed)
    const rogue_sid = try proc.spawn(.{
        .kind = .oneshot,
        .name = "job_rogue",
        .module_path = "/rogue-app.wasm",
        .grants = &.{},
    });
    const rogue_res = try proc.wait(rogue_sid);
    if (rogue_res.state != .failed) return error.ProtocolError;
    cellaris.logFmt("5. job_rogue (sid={d}) rejected by kernel as expected (state=failed)", .{rogue_sid});

    // 6. Final service listing
    const final_list = try proc.list(&list_buf);
    var it = final_list.iterator();
    while (it.next()) |svc| {
        cellaris.logFmt("   SVC #{d} [{t}/{t}] {s} ({s})", .{
            svc.id, svc.kind, svc.state, svc.name, svc.module_path,
        });
    }
    cellaris.logStr("UPI Wasm orchestrator completed successfully!");
}
