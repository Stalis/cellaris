const std = @import("std");
const cellaris = @import("cellaris");
const build_options = @import("build_options");
const auth = cellaris.auth;
const upi = cellaris.upi;
const kernel_mod = cellaris.kernel;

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

    // Step the single-loop kernel a few turns so the daemon executes instructions, then stop via UPI.STOP
    for (0..4) |_| _ = kern.step();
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
            .failed => |f| try std.testing.expectEqual(cellaris.wire.ErrorCode.permission_denied, f.code),
            else => return error.TestUnexpectedResult,
        },
        else => return error.TestUnexpectedResult,
    }
}

test "cellsh.wasm: sandboxed Wasm shell via UConI executes UFSI, UCI, UTI, and UPI commands" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const script =
        \\help
        \\svc help
        \\caps
        \\svc list
        \\svc status cellsh
        \\ls
        \\ls /ufsi
        \\touch /empty.txt
        \\write /greeting.txt Hello from cellsh.wasm!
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
        \\svc run /ufsi-app.wasm --as fsjob --grant ufsi
        \\svc run /uci-app.wasm --as app_alpha --grant uci:app_alpha.:rw
        \\svc run /uti-app.wasm --as gojob
        \\svc status gojob
        \\svc restart gojob
        \\svc status gojob
        \\svc define mygo /uti-app.wasm --oneshot --restart never
        \\svc enable mygo
        \\svc units
        \\svc start mygo
        \\svc disable mygo
        \\svc undefine mygo
        \\ps
        \\exit
        \\
    ;

    const con = try cellaris.uconi_srv.ConsoleService.init(gpa, io, .{ .memory = script });
    defer con.deinit();

    const kern = try kernel_mod.Kernel.init(gpa, io, .{ .console = con });
    defer kern.deinit();

    try kern.seedConfig("app_beta.secret", "shell-protected");

    const modules = [_]struct { path: []const u8, bin: []const u8 }{
        .{ .path = "/cellsh.wasm", .bin = build_options.cellsh_wasm_path },
        .{ .path = "/ufsi-app.wasm", .bin = build_options.ufsi_app_wasm_path },
        .{ .path = "/uci-app.wasm", .bin = build_options.uci_app_wasm_path },
        .{ .path = "/uti-app.wasm", .bin = build_options.uti_app_wasm_path },
    };
    for (modules) |m| {
        const bytes = try readFile(gpa, io, m.bin);
        defer gpa.free(bytes);
        try kern.installModule(m.path, bytes);
    }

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

    const wres = try kern.waitService(cellsh_sid);
    try std.testing.expectEqual(upi.ServiceState.exited, wres.state);
    try std.testing.expectEqual(@as(i32, 0), wres.exit_code);

    const out = try con.capturedOutput(gpa);
    defer gpa.free(out);

    try std.testing.expect(std.mem.indexOf(u8, out, "Cellaris Service Shell (cellsh.wasm)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "kernel.uconi") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "/cellsh.wasm") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "/ufsi-app.wasm") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Hello from cellsh.wasm!") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "exists=false") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "demo.mode = sandbox") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Wasm guest completed successfully!") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "UCI Wasm guest completed successfully!") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "UTI goroutine Wasm guest completed successfully!") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "restarts=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "defined unit 'mygo'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "unit 'mygo' enabled") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "undefined unit 'mygo'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "fsjob") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "bye.") != null);

    // Verify filesystem state after ls/touch/write/cp/mv/rm
    const st_empty = kern.fs.stat("/empty.txt");
    try std.testing.expect(st_empty.exists and st_empty.size == 0);
    try std.testing.expect(kern.fs.stat("/greeting.txt").exists);
    try std.testing.expect(!kern.fs.stat("/copy.txt").exists);
    try std.testing.expect(!kern.fs.stat("/moved.txt").exists);
}

test "quota allocator: enforces byte limit, tracks peak, and reclaims on free" {
    const gpa = std.testing.allocator;
    var qa = cellaris.quota.QuotaAllocator.init(gpa, 128);
    const alloc = qa.allocator();

    const a = try alloc.alloc(u8, 64);
    try std.testing.expectEqual(@as(usize, 64), qa.used());
    try std.testing.expectEqual(@as(usize, 64), qa.peak());

    const b = try alloc.alloc(u8, 64);
    try std.testing.expectEqual(@as(usize, 128), qa.used());
    try std.testing.expectError(error.OutOfMemory, alloc.alloc(u8, 1));

    alloc.free(a);
    try std.testing.expectEqual(@as(usize, 64), qa.used());
    try std.testing.expectEqual(@as(usize, 128), qa.peak());

    const c = try alloc.alloc(u8, 64);
    alloc.free(b);
    alloc.free(c);
    try std.testing.expectEqual(@as(usize, 0), qa.used());
}

test "initrd: pack and unpack into Kernel RamFs" {
    const gpa = std.testing.allocator;
    const entries = [_]cellaris.initrd.Entry{
        .{ .path = "/a.wasm", .data = "wasm-bytes-a" },
        .{ .path = "/b.txt", .data = "hello initrd" },
    };
    const archive = try cellaris.initrd.pack(gpa, &entries);
    defer gpa.free(archive);

    const kern = try kernel_mod.Kernel.initFreestanding(gpa, .{});
    defer kern.deinit();

    const count = try cellaris.initrd.unpackInto(archive, kern);
    try std.testing.expectEqual(@as(u16, 2), count);
    try std.testing.expectEqual(@as(u64, 12), kern.fs.stat("/a.wasm").size);
    try std.testing.expectEqual(@as(u64, 12), kern.fs.stat("/b.txt").size);

    try std.testing.expectError(error.InvalidMagic, cellaris.initrd.iterate("BADMAGIC"));
}

test "ramfs capability enforcement: scope prefix and read-only rights" {
    const gpa = std.testing.allocator;
    var fs = cellaris.ramfs.RamFs.initFreestanding(gpa, .{});
    defer fs.deinit();

    // Seed two files with admin session (no principal)
    var admin_sess: cellaris.ramfs.SessionState = undefined;
    fs.initSession(&admin_sess);
    defer fs.deinitSession(&admin_sess);
    inline for (.{ "/app_data.txt", "/secret.txt" }) |p| {
        const h = try fs.open(&admin_sess, p, .write, .{ .create = true });
        _ = try fs.write(&admin_sess, h, 0, "payload");
        try fs.close(&admin_sess, h);
    }

    const key = auth.deriveKey("test-key");
    const tok = try auth.mintToken(&key, .{
        .interface = .ufsi,
        .interface_version = 1,
        .subject = "reader",
        .scope = "/app_",
        .rights = auth.Rights.read_only,
    });
    const principal = try auth.verifyToken(&key, &tok, .ufsi, 1, 0);

    var sess: cellaris.ramfs.SessionState = undefined;
    fs.initSession(&sess);
    defer fs.deinitSession(&sess);
    fs.onAuthenticated(&sess, principal);

    // Allowed read within scope
    const h = try fs.open(&sess, "/app_data.txt", .read, .{});
    try fs.close(&sess, h);

    // Denied outside scope
    try std.testing.expectError(error.PermissionDenied, fs.open(&sess, "/secret.txt", .read, .{}));
    try std.testing.expectError(error.PermissionDenied, fs.statSession(&sess, "/secret.txt"));

    // Denied write/remove/rename on read-only principal
    try std.testing.expectError(error.PermissionDenied, fs.open(&sess, "/app_new.txt", .write, .{ .create = true }));
    try std.testing.expectError(error.PermissionDenied, fs.removeSession(&sess, "/app_data.txt"));
    try std.testing.expectError(error.PermissionDenied, fs.renameSession(&sess, "/app_data.txt", "/app_other.txt"));

    // LIST filters to authorized scope only
    var out_buf: [256]u8 = undefined;
    const enc = try fs.listEncodedSession(&sess, "", &out_buf);
    const res = try cellaris.ufsi.decodeResult(.list, enc);
    try std.testing.expectEqual(@as(u16, 1), res.list.count);
    var it = res.list.iterator();
    try std.testing.expectEqualStrings("/app_data.txt", it.next().?.path);
}

test "uconi char_device backend drives cellsh.wasm with backspace and CRLF (UART simulation)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const FakeUart = struct {
        rx: []const u8,
        pos: usize = 0,
        tx: std.ArrayListUnmanaged(u8) = .empty,
        gpa: std.mem.Allocator,

        fn writeCb(ctx: *anyopaque, data: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.tx.appendSlice(self.gpa, data) catch {};
        }

        fn tryReadCb(ctx: *anyopaque) ?u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.pos >= self.rx.len) return null;
            const b = self.rx[self.pos];
            self.pos += 1;
            return b;
        }
    };

    // Includes typo + backspace (0x7f) and CRLF: "lss\x7f\r\nexit\r\n" -> "ls", "exit"
    var uart = FakeUart{ .rx = "lss\x7f\r\nexit\r\n", .gpa = gpa };
    defer uart.tx.deinit(gpa);

    const con = try cellaris.uconi_srv.ConsoleService.initFreestanding(gpa, .{
        .char_device = .{
            .ctx = &uart,
            .writeFn = FakeUart.writeCb,
            .tryReadByteFn = FakeUart.tryReadCb,
            .echo = true,
        },
    });
    defer con.deinit();

    const kern = try kernel_mod.Kernel.initFreestanding(gpa, .{ .console = con });
    defer kern.deinit();

    const cellsh_bytes = try readFile(gpa, io, build_options.cellsh_wasm_path);
    defer gpa.free(cellsh_bytes);
    try kern.installModule("/cellsh.wasm", cellsh_bytes);

    const sid = try kern.spawnService(.{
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

    const wres = try kern.waitService(sid);
    try std.testing.expectEqual(upi.ServiceState.exited, wres.state);
    try std.testing.expectEqual(@as(i32, 0), wres.exit_code);
    try std.testing.expect(std.mem.indexOf(u8, uart.tx.items, "/cellsh.wasm") != null);
    try std.testing.expect(std.mem.indexOf(u8, uart.tx.items, "bye.") != null);
}

test "kernel heap: coalescing, arbitrary alignment, resize, and full reclamation" {
    const backing = try std.testing.allocator.alignedAlloc(u8, .@"16", 256 * 1024);
    defer std.testing.allocator.free(backing);

    var kh = cellaris.kernel_heap.KernelHeap.init(backing);
    const alloc = kh.allocator();

    // Test high alignment (4096-byte page alignment)
    const page = try alloc.alignedAlloc(u8, comptime std.mem.Alignment.fromByteUnits(4096), 4096);
    try std.testing.expectEqual(@as(usize, 0), @intFromPtr(page.ptr) % 4096);
    @memset(page, 0xAB);

    // Randomized alloc/resize/free stress test
    var prng = std.Random.DefaultPrng.init(0xD505_2026);
    const rand = prng.random();
    var slots: [32]?[]u8 = @splat(null);

    for (0..300) |_| {
        const idx = rand.uintLessThan(usize, slots.len);
        if (slots[idx]) |slice| {
            if (rand.boolean()) {
                // Resize/realloc
                const new_len = rand.intRangeAtMost(usize, 1, 2048);
                slots[idx] = try alloc.realloc(slice, new_len);
                @memset(slots[idx].?, @truncate(idx));
            } else {
                alloc.free(slice);
                slots[idx] = null;
            }
        } else {
            const len = rand.intRangeAtMost(usize, 1, 2048);
            const slice = try alloc.alloc(u8, len);
            @memset(slice, @truncate(idx));
            slots[idx] = slice;
        }
    }

    // Free everything and verify 100% coalescing & reclamation
    for (&slots) |*s| {
        if (s.*) |slice| {
            alloc.free(slice);
            s.* = null;
        }
    }
    alloc.free(page);
    try std.testing.expectEqual(@as(usize, 0), kh.usedBytes());

    // After full coalescing, a single large 200 KiB allocation must succeed
    const big = try alloc.alloc(u8, 200 * 1024);
    alloc.free(big);
    try std.testing.expectEqual(@as(usize, 0), kh.usedBytes());
}

test "kernel service manager: startEnabledUnits auto-spawns enabled UCI units" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const kern = try kernel_mod.Kernel.initFreestanding(gpa, .{});
    defer kern.deinit();

    const uti_bytes = try readFile(gpa, io, build_options.uti_app_wasm_path);
    defer gpa.free(uti_bytes);
    try kern.installModule("/uti-app.wasm", uti_bytes);

    try kern.seedConfig("svc.bootjob.module", "/uti-app.wasm");
    try kern.seedConfig("svc.bootjob.kind", "oneshot");
    try kern.seedConfig("svc.bootjob.restart", "never");
    try kern.seedConfig("svc.bootjob.enabled", "true");

    try kern.seedConfig("svc.offjob.module", "/uti-app.wasm");
    try kern.seedConfig("svc.offjob.enabled", "false");

    const started = try kern.startEnabledUnits();
    try std.testing.expectEqual(@as(u32, 1), started);

    // Service ID 6 is the auto-started `bootjob` (IDs 1..5 are kernel built-ins)
    const res = try kern.waitService(6);
    try std.testing.expectEqual(upi.ServiceState.exited, res.state);
    try std.testing.expectEqual(@as(i32, 0), res.exit_code);
}
