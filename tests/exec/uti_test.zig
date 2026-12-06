const std = @import("std");
const dsos = @import("dsos");
const build_options = @import("build_options");
const uti = dsos.uti;
const exec_host = dsos.exec_host;
const wasm = dsos.wasm;

fn readFile(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(8 * 1024 * 1024));
}

test "uti codec: round-trips for spawn, channels, and select" {
    var buf: [512]u8 = undefined;

    const sp_enc = try uti.encodeRequest(.{ .spawn = .{ .func_ref = 7, .arg = 0xdeadbeef, .stack_size = 16384 } }, &buf);
    const sp_dec = try uti.decodeRequest(@intFromEnum(uti.Opcode.spawn), sp_enc);
    try std.testing.expectEqual(@as(u32, 7), sp_dec.spawn.func_ref);
    try std.testing.expectEqual(@as(u64, 0xdeadbeef), sp_dec.spawn.arg);
    try std.testing.expectEqual(@as(u32, 16384), sp_dec.spawn.stack_size);

    const arms = [_]uti.SelectArm{
        .{ .kind = .recv, .handle = @enumFromInt(1) },
        .{ .kind = .send, .handle = @enumFromInt(2), .data = "payload" },
    };
    const sel_enc = try uti.encodeRequest(.{ .chan_select = .{ .non_blocking = true, .arms = &arms } }, &buf);
    const sel_dec = try uti.decodeRequest(@intFromEnum(uti.Opcode.chan_select), sel_enc);
    try std.testing.expect(sel_dec.chan_select.non_blocking);
    try std.testing.expectEqual(@as(usize, 2), sel_dec.chan_select.arms().len);
    try std.testing.expectEqual(uti.SelectArmKind.recv, sel_dec.chan_select.arms()[0].kind);
    try std.testing.expectEqualStrings("payload", sel_dec.chan_select.arms()[1].data);

    const res_enc = try uti.encodeResult(.{ .chan_select = .{ .selected_arm = 0, .closed = false, .data = "hi" } }, &buf);
    const res_dec = try uti.decodeResult(.chan_select, res_enc);
    try std.testing.expectEqual(@as(u8, 0), res_dec.chan_select.selected_arm);
    try std.testing.expect(!res_dec.chan_select.closed);
    try std.testing.expectEqualStrings("hi", res_dec.chan_select.data);
}

test "uti scheduler: real Zig uti-app.wasm exercises goroutines, channels, select, and fuel preemption" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const wasm_bytes = try readFile(gpa, io, build_options.uti_app_wasm_path);
    defer gpa.free(wasm_bytes);

    var host_env = exec_host.Host.init(gpa, .{ .log_enabled = true });
    defer host_env.deinit();

    const stats = try wasm.executeScheduled(
        gpa,
        wasm_bytes,
        &host_env,
        .{},
        .{ .fuel = 5_000_000 },
        .{ .quantum = 2048, .virtual_clock = true },
    );

    try std.testing.expectEqual(@as(i32, 0), stats.exit_code);
    // Main + rendezvousProducer + 2 fanInWorkers + slowSender + fastSender + cpuHog + nimble = 8 goroutines
    try std.testing.expectEqual(@as(u32, 8), stats.goroutines_spawned);
    try std.testing.expect(stats.context_switches >= 15);

    const logs = host_env.capturedLogs();
    try std.testing.expect(std.mem.indexOf(u8, logs, "Unbuffered rendezvous OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, logs, "Buffered fan-in & close drain OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, logs, "Go select (default + blocking fast/slow) OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, logs, "Fuel-quantum preemption verified") != null);
    try std.testing.expect(std.mem.indexOf(u8, logs, "UTI goroutine Wasm guest completed successfully!") != null);
}

test "uti scheduler: detects Go-style deadlock when all goroutines are asleep" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const wasm_bytes = try readFile(gpa, io, build_options.deadlock_app_wasm_path);
    defer gpa.free(wasm_bytes);

    var host_env = exec_host.Host.init(gpa, .{ .log_enabled = true });
    defer host_env.deinit();

    try std.testing.expectError(
        error.Deadlock,
        wasm.executeScheduled(gpa, wasm_bytes, &host_env, .{}, .{ .fuel = 1_000_000 }, .{ .quantum = 2048 }),
    );
}

test "uti scheduler: existing ufsi-app.wasm runs identically under scheduled mode" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const wasm_bytes = try readFile(gpa, io, build_options.ufsi_app_wasm_path);
    defer gpa.free(wasm_bytes);

    var fs = dsos.ramfs.RamFs.init(gpa, io, .{});
    defer fs.deinit();

    const LocalCtx = struct {
        fs: *dsos.ramfs.RamFs,
        session: dsos.ramfs.SessionState = undefined,
        fn dispatch(ptr: *anyopaque, op: u16, payload: []const u8, out: []u8) dsos.wire.DispatchResult {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.fs.handle(&self.session, op, payload, out);
        }
    };
    var ctx: LocalCtx = .{ .fs = &fs };
    fs.initSession(&ctx.session);
    defer fs.deinitSession(&ctx.session);

    var ep = try exec_host.LocalEndpoint.init(gpa, &ctx, LocalCtx.dispatch, 32);
    defer ep.deinit();

    var host_env = exec_host.Host.init(gpa, .{ .log_enabled = true });
    defer host_env.deinit();
    _ = try host_env.grantCapability(.{
        .interface = dsos.ufsi.interface_id,
        .interface_version = dsos.ufsi.version,
        .target = .{ .local = &ep },
    });

    const stats = try wasm.executeScheduled(gpa, wasm_bytes, &host_env, .{}, .{ .fuel = 5_000_000 }, .{ .quantum = 4096 });
    try std.testing.expectEqual(@as(i32, 0), stats.exit_code);
    try std.testing.expectEqual(@as(u32, 1), stats.goroutines_spawned);
    try std.testing.expect(fs.stat("/wasm-hello.txt").exists);
}
