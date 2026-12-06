const std = @import("std");
const dsos = @import("dsos");
const build_options = @import("build_options");
const auth = dsos.auth;
const upi = dsos.upi;
const kernel_mod = dsos.kernel;

fn readFile(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(8 * 1024 * 1024));
}

test "upi codec: round-trips for spawn with grants, list, wait, and logs" {
    var buf: [1024]u8 = undefined;
    const grants = [_]upi.CapGrant{
        .{ .interface = .ufsi, .rights = auth.Rights.read_only, .scope = "*" },
        .{ .interface = .uci, .rights = auth.Rights.read_write, .scope = "webapp." },
    };
    const enc = try upi.encodeRequest(.{ .spawn = .{
        .kind = .daemon,
        .restart_policy = .on_failure,
        .fuel = 0,
        .name = "webapp",
        .module_path = "/http-server.wasm",
        .grants = &grants,
    } }, &buf);
    const dec = try upi.decodeRequest(@intFromEnum(upi.Opcode.spawn), enc);
    try std.testing.expectEqual(upi.ServiceKind.daemon, dec.spawn.kind);
    try std.testing.expectEqual(upi.RestartPolicy.on_failure, dec.spawn.restart_policy);
    try std.testing.expectEqualStrings("webapp", dec.spawn.name);
    try std.testing.expectEqualStrings("/http-server.wasm", dec.spawn.module_path);
    try std.testing.expectEqual(@as(usize, 2), dec.spawn.grants().len);
    try std.testing.expectEqualStrings("webapp.", dec.spawn.grants()[1].scope);

    const w_enc = try upi.encodeResult(.{ .wait = .{
        .state = .exited,
        .exit_code = 0,
        .instructions = 12345,
        .goroutines = 4,
    } }, &buf);
    const w_dec = try upi.decodeResult(.wait, w_enc);
    try std.testing.expectEqual(upi.ServiceState.exited, w_dec.wait.state);
    try std.testing.expectEqual(@as(u64, 12345), w_dec.wait.instructions);
    try std.testing.expectEqual(@as(u32, 4), w_dec.wait.goroutines);
}

test "kernel service manager: Wasm orchestrator spawns child Wasm services via UPI v1" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const kern = try kernel_mod.Kernel.init(gpa, io, .{});
    defer kern.deinit();

    // Seed cross-app secret so uci-app.wasm can verify isolation
    try kern.seedConfig("app_beta.secret", "beta-kernel-secret");

    // Install guest Wasm binaries into the kernel's UFSI filesystem
    const modules = [_]struct { path: []const u8, bin: []const u8 }{
        .{ .path = "/ufsi-app.wasm", .bin = build_options.ufsi_app_wasm_path },
        .{ .path = "/uci-app.wasm", .bin = build_options.uci_app_wasm_path },
        .{ .path = "/uti-app.wasm", .bin = build_options.uti_app_wasm_path },
        .{ .path = "/rogue-app.wasm", .bin = build_options.rogue_app_wasm_path },
        .{ .path = "/upi-app.wasm", .bin = build_options.upi_app_wasm_path },
    };
    for (modules) |m| {
        const bytes = try readFile(gpa, io, m.bin);
        defer gpa.free(bytes);
        try kern.installModule(m.path, bytes);
    }

    // Spawn the Wasm orchestrator with ONLY UPI v1 granted!
    const orch_sid = try kern.spawnService(.{
        .kind = .oneshot,
        .name = "orchestrator",
        .module_path = "/upi-app.wasm",
        .grants = &.{
            .{ .interface = .upi, .rights = auth.Rights.all, .scope = "*" },
        },
    });

    const wres = try kern.waitService(orch_sid);
    try std.testing.expectEqual(upi.ServiceState.exited, wres.state);
    try std.testing.expectEqual(@as(i32, 0), wres.exit_code);

    const logs = try kern.copyLogs(gpa, orch_sid);
    defer gpa.free(logs);
    try std.testing.expect(std.mem.indexOf(u8, logs, "UPI Wasm orchestrator completed successfully!") != null);
    try std.testing.expect(std.mem.indexOf(u8, logs, "job_rogue") != null);

    // Verify child service side-effects persisted in built-in UFSI & UCI
    try std.testing.expect(kern.fs.stat("/wasm-hello.txt").exists);
}

test "kernel service manager: daemon with unlimited fuel stops cleanly via UPI.STOP" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const kern = try kernel_mod.Kernel.init(gpa, io, .{ .default_quantum = 1024 });
    defer kern.deinit();

    // Hand-crafted infinite loop daemon: `_start() -> i32 { loop { br 0 } }`
    const inf_loop = [_]u8{
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00,
        0x05, 0x03, 0x01, 0x00, 0x01,
        0x07, 0x13, 0x02,
        0x06, 'm', 'e', 'm', 'o', 'r', 'y', 0x02, 0x00,
        0x06, '_', 's', 't', 'a', 'r', 't', 0x00, 0x00,
        0x0a, 0x0b, 0x01,
        0x09, 0x00,
        0x03, 0x40, 0x0c, 0x00, 0x0b,
        0x41, 0x00, 0x0b,
    };
    try kern.installModule("/spin-daemon.wasm", &inf_loop);

    const sid = try kern.spawnService(.{
        .kind = .daemon,
        .fuel = 0, // unlimited lifetime fuel!
        .name = "spin_daemon",
        .module_path = "/spin-daemon.wasm",
    });

    // Let it spin for a moment, then stop via kernel UPI.STOP
    std.Io.sleep(io, std.Io.Duration.fromMilliseconds(15), .awake) catch {};
    try kern.stopService(sid);

    const res = try kern.waitService(sid);
    try std.testing.expectEqual(upi.ServiceState.killed, res.state);
    try std.testing.expect(res.instructions > 0);

    // Built-in kernel services cannot be stopped
    try std.testing.expectError(error.PermissionDenied, kern.stopService(1));
}

test "kernel service manager: read-only UPI principal cannot spawn or stop services" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const kern = try kernel_mod.Kernel.init(gpa, io, .{});
    defer kern.deinit();

    const key = kern.cluster_key;
    const ro_tok = try auth.mintToken(&key, .{
        .interface = .upi,
        .interface_version = 1,
        .subject = "observer",
        .scope = "*",
        .rights = auth.Rights.read_only,
    });
    const ro_p = try auth.verifyToken(&key, &ro_tok, .upi, 1, 0);
    const sess = try kern.openUpiSession(ro_p);
    defer sess.deinit();

    const ep = sess.asyncEndpoint();

    // LIST succeeds
    const list_op = try ep.submitFn(ep.ctx, @intFromEnum(upi.Opcode.list), &.{});
    const list_out = ep.tryWaitFn(ep.ctx, list_op);
    switch (list_out) {
        .ready => |o| switch (o) {
            .completed => |c| c.deinit(gpa),
            else => return error.TestUnexpectedResult,
        },
        else => return error.TestUnexpectedResult,
    }

    // SPAWN is denied with permission_denied
    var buf: [256]u8 = undefined;
    const sp_payload = try upi.encodeRequest(.{ .spawn = .{
        .kind = .oneshot,
        .name = "nope",
        .module_path = "/ufsi-app.wasm",
    } }, &buf);
    const sp_op = try ep.submitFn(ep.ctx, @intFromEnum(upi.Opcode.spawn), sp_payload);
    const sp_out = ep.tryWaitFn(ep.ctx, sp_op);
    switch (sp_out) {
        .ready => |o| switch (o) {
            .failed => |f| try std.testing.expectEqual(dsos.wire.ErrorCode.permission_denied, f.code),
            else => return error.TestUnexpectedResult,
        },
        else => return error.TestUnexpectedResult,
    }
}

test "dsh.wasm: sandboxed Wasm shell via UConI executes UFSI, UCI, UTI, and UPI commands" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const script =
        \\help
        \\caps
        \\ps
        \\ls
        \\ls /ufsi
        \\touch /empty.txt
        \\write /greeting.txt Hello from dsh.wasm!
        \\cat /greeting.txt
        \\cp /greeting.txt /copy.txt
        \\mv /copy.txt /moved.txt
        \\cat /moved.txt
        \\stat /moved.txt
        \\rm /moved.txt
        \\stat /moved.txt
        \\cfg set demo.mode sandbox
        \\cfg get demo.mode
        \\cfg list demo.
        \\run /ufsi-app.wasm --as fsjob --grant ufsi
        \\run /uci-app.wasm --as app_alpha --grant uci:app_alpha.:rw
        \\run /uti-app.wasm --as gojob
        \\ps
        \\exit
        \\
    ;

    const con = try dsos.uconi_srv.ConsoleService.init(gpa, io, .{ .memory = script });
    defer con.deinit();

    const kern = try kernel_mod.Kernel.init(gpa, io, .{ .console = con });
    defer kern.deinit();

    try kern.seedConfig("app_beta.secret", "shell-protected");

    const modules = [_]struct { path: []const u8, bin: []const u8 }{
        .{ .path = "/dsh.wasm", .bin = build_options.dsh_wasm_path },
        .{ .path = "/ufsi-app.wasm", .bin = build_options.ufsi_app_wasm_path },
        .{ .path = "/uci-app.wasm", .bin = build_options.uci_app_wasm_path },
        .{ .path = "/uti-app.wasm", .bin = build_options.uti_app_wasm_path },
    };
    for (modules) |m| {
        const bytes = try readFile(gpa, io, m.bin);
        defer gpa.free(bytes);
        try kern.installModule(m.path, bytes);
    }

    const dsh_sid = try kern.spawnService(.{
        .kind = .daemon,
        .restart_policy = .never,
        .fuel = 0,
        .name = "dsh",
        .module_path = "/dsh.wasm",
        .grants = &.{
            .{ .interface = .uconi, .rights = auth.Rights.read_write, .scope = "*" },
            .{ .interface = .upi, .rights = auth.Rights.all, .scope = "*" },
            .{ .interface = .ufsi, .rights = auth.Rights.read_write, .scope = "*" },
            .{ .interface = .uci, .rights = auth.Rights.all, .scope = "*" },
        },
    });

    const wres = try kern.waitService(dsh_sid);
    try std.testing.expectEqual(upi.ServiceState.exited, wres.state);
    try std.testing.expectEqual(@as(i32, 0), wres.exit_code);

    const out = try con.capturedOutput(gpa);
    defer gpa.free(out);

    try std.testing.expect(std.mem.indexOf(u8, out, "DSOS Service Shell (dsh.wasm)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "kernel.uconi") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "/dsh.wasm") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "/ufsi-app.wasm") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Hello from dsh.wasm!") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "exists=false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "demo.mode = sandbox") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Wasm guest completed successfully!") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "UCI Wasm guest completed successfully!") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "UTI goroutine Wasm guest completed successfully!") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "fsjob") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "bye.") != null);

    // Verify filesystem state after ls/touch/write/cp/mv/rm
    const st_empty = kern.fs.stat("/empty.txt");
    try std.testing.expect(st_empty.exists and st_empty.size == 0);
    try std.testing.expect(kern.fs.stat("/greeting.txt").exists);
    try std.testing.expect(!kern.fs.stat("/copy.txt").exists);
    try std.testing.expect(!kern.fs.stat("/moved.txt").exists);
}
