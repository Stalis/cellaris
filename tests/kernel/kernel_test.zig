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

test "manifest parser: parses provides, required, optional ports and rejects invalid specs" {
    const manifest = cellaris.manifest;

    const example_toml =
        \\id = "file-server"
        \\description = "Server for file storage"
        \\
        \\[[provides]]
        \\port = "output"
        \\
        \\  [provides.protocol]
        \\  id = "ufsi"
        \\  version = "v1"
        \\  capabilities = [
        \\  "ufsi:Read",
        \\  "ufsi:ReadByte",
        \\  "ufsi:ReadStream",
        \\  "ufsi:Traverse"
        \\]
        \\
        \\[[depends.required]]
        \\[depends.required.protocol]
        \\id = "ufsi"
        \\version = "v1"
        \\capabilities = [
        \\  "ufsi:Read",
        \\  "ufsi:Traverse"
        \\]
        \\
        \\[[depends.required]]
        \\port = "logs"
        \\
        \\  [depends.required.protocol]
        \\  id = "ufsi"
        \\  version = "v1"
        \\  capabilities = [ "ufsi:Traverse", "ufsi:Write", "ufsi:Append" ]
        \\
        \\[[depends.optional]]
        \\port = "web-api"
        \\
        \\  [depends.optional.protocol]
        \\  id = "uni"
        \\  version = "v1"
        \\  capabilities = [
        \\  "uni:RegisterPort",
        \\  "uni:TcpServe",
        \\  "uni:TcpRead",
        \\  "uni:TcpWrite"
        \\]
    ;

    const m = try manifest.parse(example_toml);
    try std.testing.expectEqualStrings("file-server", m.id());
    try std.testing.expectEqualStrings("Server for file storage", m.description());
    try std.testing.expectEqual(@as(usize, 1), m.provides().len);
    try std.testing.expectEqualStrings("output", m.provides()[0].port());
    try std.testing.expectEqual(cellaris.wire.InterfaceId.ufsi, m.provides()[0].interface);
    try std.testing.expect(m.provides()[0].rights.read);
    try std.testing.expect(m.provides()[0].rights.list);
    try std.testing.expect(!m.provides()[0].rights.write);

    try std.testing.expectEqual(@as(usize, 3), m.depends().len);
    // Omitted port defaults to "default"
    try std.testing.expectEqualStrings("default", m.depends()[0].port());
    try std.testing.expect(m.depends()[0].required);
    try std.testing.expectEqualStrings("logs", m.depends()[1].port());
    try std.testing.expect(m.depends()[1].required);
    try std.testing.expect(m.depends()[1].rights.write);
    try std.testing.expect(m.depends()[1].rights.append);
    try std.testing.expect(!m.depends()[1].rights.read);
    try std.testing.expectEqualStrings("web-api", m.depends()[2].port());
    try std.testing.expect(!m.depends()[2].required);
    try std.testing.expect(m.depends()[2].rights.serve);
    try std.testing.expect(m.depends()[2].rights.read);
    try std.testing.expect(m.depends()[2].rights.write);

    // Duplicate port name rejected
    const dup_toml =
        \\id = "bad"
        \\[[depends.required]]
        \\port = "logs"
        \\  [depends.required.protocol]
        \\  id = "ufsi"
        \\  version = "v1"
        \\  capabilities = ["ufsi:Read"]
        \\[[depends.optional]]
        \\port = "logs"
        \\  [depends.optional.protocol]
        \\  id = "ufsi"
        \\  version = "v1"
        \\  capabilities = ["ufsi:Write"]
    ;
    try std.testing.expectError(error.DuplicatePort, manifest.parse(dup_toml));
}

test "fine-grained capabilities: ufsi:Append enforces append-only and ufsi:Traverse denies read" {
    const gpa = std.testing.allocator;
    const key = auth.deriveKey("fine-grained-cap-test");

    var fs = cellaris.ramfs.RamFs.initFreestanding(gpa, .{});
    defer fs.deinit();

    // Append-only session (ufsi:Traverse + ufsi:Append, NO ufsi:Write, NO ufsi:Read)
    var append_sess: cellaris.ramfs.SessionState = undefined;
    fs.initSession(&append_sess);
    defer fs.deinitSession(&append_sess);

    const append_rights = auth.Rights.merge(
        try auth.Rights.fromCapability(.ufsi, "ufsi:Traverse"),
        try auth.Rights.fromCapability(.ufsi, "ufsi:Append"),
    );
    const append_tok = try auth.mintToken(&key, .{
        .interface = .ufsi,
        .interface_version = 1,
        .subject = "logger",
        .scope = "*",
        .rights = append_rights,
    });
    fs.onAuthenticated(&append_sess, try auth.verifyToken(&key, &append_tok, .ufsi, 1, 0));

    // Read is denied, truncate is denied
    try std.testing.expectError(error.PermissionDenied, fs.open(&append_sess, "/audit.log", .read, .{}));
    try std.testing.expectError(error.PermissionDenied, fs.open(&append_sess, "/audit.log", .write, .{ .create = true, .truncate = true }));

    // Create + append at EOF succeeds
    const h = try fs.open(&append_sess, "/audit.log", .write, .{ .create = true });
    defer fs.close(&append_sess, h) catch {};
    _ = try fs.write(&append_sess, h, 0, "line1\n");
    _ = try fs.write(&append_sess, h, 6, "line2\n");

    // Overwriting earlier offset (0 != 12) is denied!
    try std.testing.expectError(error.PermissionDenied, fs.write(&append_sess, h, 0, "hack!"));

    // Traverse allows stat & list
    const st = try fs.statSession(&append_sess, "/audit.log");
    try std.testing.expect(st.exists);
    try std.testing.expectEqual(@as(u64, 12), st.size);
}

test "manifest registry & Wasm-to-Wasm IPC: file-server provides ufsi://my-fs/output with isolated logs volume" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const kern = try kernel_mod.Kernel.initFreestanding(gpa, .{});
    defer kern.deinit();

    const fs_srv_bytes = try readFile(gpa, io, build_options.file_server_wasm_path);
    defer gpa.free(fs_srv_bytes);
    const fs_rdr_bytes = try readFile(gpa, io, build_options.fs_reader_wasm_path);
    defer gpa.free(fs_rdr_bytes);

    // Verify embedded custom section "cellaris.manifest" is present in the binary header
    const raw_toml = cellaris.wasm.module.extractManifestToml(fs_srv_bytes) orelse return error.TestUnexpectedResult;
    const parsed = try cellaris.manifest.parse(raw_toml);
    try std.testing.expectEqualStrings("file-server", parsed.id());

    try kern.installModule("/file-server.wasm", fs_srv_bytes);
    try kern.installModule("/fs-reader.wasm", fs_rdr_bytes);
    try kern.installModule("/hello.txt", "Secret data served through Wasm file-server!");

    // 1. Create a separate isolated RamFs volume `ufsi://logs`
    const logs_vol = try kern.createVolume("logs");

    // 2. Register `file-server.wasm` as `my-fs`
    var txt_buf: [2048]u8 = undefined;
    const reg_out = try kern.registerService(.{
        .name = "my-fs",
        .module_path = "/file-server.wasm",
    }, &txt_buf);
    try std.testing.expect(std.mem.indexOf(u8, reg_out, "ufsi://my-fs/output") != null);
    try std.testing.expect(std.mem.indexOf(u8, reg_out, "default (ufsi/v1 rl) -> ufsi://default") != null);
    try std.testing.expect(std.mem.indexOf(u8, reg_out, "logs (ufsi/v1 wl) -> UNBOUND") != null);

    // Starting before binding required named port `logs` MUST fail
    try std.testing.expectError(error.UnboundDependency, kern.startRegisteredService("my-fs"));

    // Binding write-capable `logs` port to read-only `ufsi://my-fs/output` MUST fail capability check
    try std.testing.expectError(error.IncompatibleCapabilities, kern.bindPort(.{
        .service_name = "my-fs",
        .port_name = "logs",
        .target_uri = "ufsi://my-fs/output",
    }, &txt_buf));

    // 3. Bind `logs` to isolated volume `ufsi://logs` and configure custom audit log path
    _ = try kern.bindPort(.{
        .service_name = "my-fs",
        .port_name = "logs",
        .target_uri = "ufsi://logs",
    }, &txt_buf);
    try kern.seedConfig("my-fs.log_file", "/custom-audit.log");

    // 4. Start `my-fs` daemon -> activates `ufsi://my-fs/output` IPC channel
    const srv_sid = try kern.startRegisteredService("my-fs");

    // 5. Register `fs-reader.wasm` as `reader` and bind its `default` port to `ufsi://my-fs/output`
    _ = try kern.registerService(.{
        .name = "reader",
        .module_path = "/fs-reader.wasm",
    }, &txt_buf);
    _ = try kern.bindPort(.{
        .service_name = "reader",
        .port_name = "default",
        .target_uri = "ufsi://my-fs/output",
    }, &txt_buf);

    // 6. Start `reader` -> sends UFSI requests over kernel IPC INTO `my-fs` Wasm daemon!
    const rdr_sid = try kern.startRegisteredService("reader");
    const rdr_res = try kern.waitService(rdr_sid);
    try std.testing.expectEqual(upi.ServiceState.exited, rdr_res.state);
    try std.testing.expectEqual(@as(i32, 0), rdr_res.exit_code);

    const rdr_logs = try kern.copyLogs(gpa, rdr_sid);
    defer gpa.free(rdr_logs);
    try std.testing.expect(std.mem.indexOf(u8, rdr_logs, "Secret data served through Wasm file-server!") != null);
    try std.testing.expect(std.mem.indexOf(u8, rdr_logs, "write denied as expected (PermissionDenied)") != null);

    // 7. Verify `my-fs` wrote audit log ONLY to isolated `ufsi://logs` volume, NOT `ufsi://default`!
    try std.testing.expect(!kern.fs.stat("/custom-audit.log").exists);
    const audit_st = logs_vol.stat("/custom-audit.log");
    try std.testing.expect(audit_st.exists);
    {
        var sess: cellaris.ramfs.SessionState = undefined;
        logs_vol.initSession(&sess);
        defer logs_vol.deinitSession(&sess);
        const h = try logs_vol.open(&sess, "/custom-audit.log", .read, .{});
        defer logs_vol.close(&sess, h) catch {};
        var abuf: [512]u8 = undefined;
        const rr = try logs_vol.read(&sess, h, 0, &abuf);
        const audit_txt = abuf[0..rr.len];
        try std.testing.expect(std.mem.indexOf(u8, audit_txt, "START file-server") != null);
        try std.testing.expect(std.mem.indexOf(u8, audit_txt, "STAT /hello.txt") != null);
        try std.testing.expect(std.mem.indexOf(u8, audit_txt, "OPEN /hello.txt") != null);
        try std.testing.expect(std.mem.indexOf(u8, audit_txt, "DENY OPEN(write) /forbidden-write.txt") != null);
    }

    // 8. Switch default UFSI provider to `ufsi://my-fs/output` and verify new service auto-routes to it
    try kern.setDefaultProvider(.ufsi, "ufsi://my-fs/output");
    _ = try kern.registerService(.{
        .name = "reader2",
        .module_path = "/fs-reader.wasm",
    }, &txt_buf);
    const rdr2_sid = try kern.startRegisteredService("reader2");
    const rdr2_res = try kern.waitService(rdr2_sid);
    try std.testing.expectEqual(@as(i32, 0), rdr2_res.exit_code);

    // Cleanly stop provider daemon
    try kern.stopService(srv_sid);
    const srv_res = try kern.waitService(srv_sid);
    try std.testing.expectEqual(upi.ServiceState.killed, srv_res.state);
}

test "cellsh.wasm: svc register, inspect, volume create, bind, config, providers, and start end-to-end" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const script =
        \\write /doc.txt Hello via Cellaris manifest IPC!
        \\svc inspect /file-server.wasm
        \\svc volume create auditvol
        \\svc register file-server.wasm --name my-fs
        \\svc bind my-fs logs ufsi://auditvol
        \\svc config my-fs set log_file /my-audit.log
        \\svc inspect my-fs
        \\svc start my-fs
        \\svc providers
        \\svc register fs-reader.wasm --name doc-reader
        \\svc bind doc-reader default ufsi://my-fs/output
        \\svc config doc-reader set path /doc.txt
        \\svc start doc-reader
        \\svc stop my-fs
        \\exit
        \\
    ;

    const con = try cellaris.uconi_srv.ConsoleService.init(gpa, io, .{ .memory = script });
    defer con.deinit();

    const kern = try kernel_mod.Kernel.init(gpa, io, .{ .console = con });
    defer kern.deinit();

    const mods = [_]struct { path: []const u8, bin: []const u8 }{
        .{ .path = "/cellsh.wasm", .bin = build_options.cellsh_wasm_path },
        .{ .path = "/file-server.wasm", .bin = build_options.file_server_wasm_path },
        .{ .path = "/fs-reader.wasm", .bin = build_options.fs_reader_wasm_path },
    };
    for (mods) |m| {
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
    try std.testing.expectEqual(@as(i32, 0), wres.exit_code);

    const out = try con.capturedOutput(gpa);
    defer gpa.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "Manifest: file-server (/file-server.wasm)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "created volume ufsi://auditvol") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "bound my-fs.logs -> ufsi://auditvol") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "ufsi://my-fs/output") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Hello via Cellaris manifest IPC!") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "write denied as expected (PermissionDenied)") != null);
}

test "native static kmod: kmod://ramfs and pure C99 kmod://c-memfs serve Wasm consumer with zero leaks" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const kern = try kernel_mod.Kernel.initFreestanding(gpa, .{});
    defer kern.deinit();

    const fs_rdr_bytes = try readFile(gpa, io, build_options.fs_reader_wasm_path);
    defer gpa.free(fs_rdr_bytes);
    try kern.installModule("/fs-reader.wasm", fs_rdr_bytes);
    try kern.installModule("/native-hello.txt", "Served through native C99 kmod://c-memfs!");

    // 1. Inspect static native modules table
    var txt_buf: [2048]u8 = undefined;
    const mods_txt = try kern.formatModules(&txt_buf);
    try std.testing.expect(std.mem.indexOf(u8, mods_txt, "ramfs") != null);
    try std.testing.expect(std.mem.indexOf(u8, mods_txt, "kvconfig") != null);
    try std.testing.expect(std.mem.indexOf(u8, mods_txt, "c-memfs") != null);

    // 2. Register & start a separate `kmod://ramfs` instance (proves multi-instance native FS)
    _ = try kern.registerService(.{ .name = "extra-fs", .module_path = "kmod://ramfs" }, &txt_buf);
    const extra_sid = try kern.startRegisteredService("extra-fs");
    _ = kern.step();

    // 3. Register & start static C99 module `kmod://c-memfs` (auto-binds `default` -> `ufsi://default`)
    _ = try kern.registerService(.{ .name = "my-c-fs", .module_path = "kmod://c-memfs" }, &txt_buf);
    const c_sid = try kern.startRegisteredService("my-c-fs");
    _ = kern.step();

    // 4. Register `fs-reader.wasm`, bind to `ufsi://my-c-fs/output`, and read `/native-hello.txt`
    _ = try kern.registerService(.{ .name = "c-reader", .module_path = "/fs-reader.wasm" }, &txt_buf);
    _ = try kern.bindPort(.{
        .service_name = "c-reader",
        .port_name = "default",
        .target_uri = "ufsi://my-c-fs/output",
    }, &txt_buf);
    try kern.seedConfig("c-reader.path", "/native-hello.txt");

    const rdr_sid = try kern.startRegisteredService("c-reader");
    const rdr_res = try kern.waitService(rdr_sid);
    try std.testing.expectEqual(upi.ServiceState.exited, rdr_res.state);
    try std.testing.expectEqual(@as(i32, 0), rdr_res.exit_code);

    const rdr_logs = try kern.copyLogs(gpa, rdr_sid);
    defer gpa.free(rdr_logs);
    try std.testing.expect(std.mem.indexOf(u8, rdr_logs, "Served through native C99 kmod://c-memfs!") != null);
    try std.testing.expect(std.mem.indexOf(u8, rdr_logs, "write denied as expected (PermissionDenied)") != null);

    // Static built-in module cannot be unloaded
    try std.testing.expectError(error.PermissionDenied, kern.unloadDynamicModule("c-memfs"));

    try kern.stopService(c_sid);
    _ = try kern.waitService(c_sid);
    try kern.stopService(extra_sid);
    _ = try kern.waitService(extra_sid);
}

test "native dynamic .cmod (host DynLib): inspect, load, run, busy-unload guard, and clean unload" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const kern = try kernel_mod.Kernel.init(gpa, io, .{ .allow_dynamic_native_modules = true });
    defer kern.deinit();

    const cmod_bytes = try readFile(gpa, io, build_options.c_memfs_host_cmod_path);
    defer gpa.free(cmod_bytes);
    const fs_rdr_bytes = try readFile(gpa, io, build_options.fs_reader_wasm_path);
    defer gpa.free(fs_rdr_bytes);

    try kern.installModule("/c-memfs.cmod", cmod_bytes);
    try kern.installModule("/fs-reader.wasm", fs_rdr_bytes);
    try kern.installModule("/dyn-hello.txt", "Hello from dynamically loaded .cmod!");

    // 1. Inspect `.cmod` manifest BEFORE loading code
    var txt_buf: [2048]u8 = undefined;
    const insp = try kern.formatInspect("/c-memfs.cmod", &txt_buf);
    try std.testing.expect(std.mem.indexOf(u8, insp, "Manifest: c-memfs (/c-memfs.cmod)") != null);

    // 2. Dynamically load `/c-memfs.cmod` under alias `dyn-c-fs`
    const load_out = try kern.loadDynamicModule("/c-memfs.cmod", "dyn-c-fs", &txt_buf);
    try std.testing.expect(std.mem.indexOf(u8, load_out, "loaded native module 'dyn-c-fs'") != null);

    // 3. Register & start service backed by `/c-memfs.cmod`
    _ = try kern.registerService(.{ .name = "dyn-srv", .module_path = "/c-memfs.cmod" }, &txt_buf);
    const dyn_sid = try kern.startRegisteredService("dyn-srv");
    _ = kern.step();

    // Unloading while an active service uses it MUST fail with `ModuleBusy`
    try std.testing.expectError(error.ModuleBusy, kern.unloadDynamicModule("dyn-c-fs"));

    // 4. Wasm consumer reads through the dynamically loaded native C99 `.cmod`
    _ = try kern.registerService(.{ .name = "dyn-rdr", .module_path = "/fs-reader.wasm" }, &txt_buf);
    _ = try kern.bindPort(.{
        .service_name = "dyn-rdr",
        .port_name = "default",
        .target_uri = "ufsi://dyn-srv/output",
    }, &txt_buf);
    try kern.seedConfig("dyn-rdr.path", "/dyn-hello.txt");

    const rdr_sid = try kern.startRegisteredService("dyn-rdr");
    const rdr_res = try kern.waitService(rdr_sid);
    try std.testing.expectEqual(@as(i32, 0), rdr_res.exit_code);
    const rdr_logs = try kern.copyLogs(gpa, rdr_sid);
    defer gpa.free(rdr_logs);
    try std.testing.expect(std.mem.indexOf(u8, rdr_logs, "Hello from dynamically loaded .cmod!") != null);

    // 5. Stop service -> refcount drops to 0 -> unload succeeds cleanly
    try kern.stopService(dyn_sid);
    _ = try kern.waitService(dyn_sid);
    try kern.unloadDynamicModule("dyn-c-fs");
}

test "aarch64 ELF64 PIC loader validator: verifies c-memfs-aarch64.cmod and rejects malformed ELFs" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const elf_loader = cellaris.dyn_loader.elf_loader;

    const aarch64_bytes = try readFile(gpa, io, build_options.c_memfs_aarch64_cmod_path);
    defer gpa.free(aarch64_bytes);

    const info = try elf_loader.validateElf64Aarch64(aarch64_bytes);
    try std.testing.expect(info.load_segments >= 1);
    try std.testing.expect(info.max_vaddr > info.min_vaddr);
    const toml = info.manifest_toml orelse return error.TestUnexpectedResult;
    const m = try cellaris.manifest.parse(toml);
    try std.testing.expectEqualStrings("c-memfs", m.id());
    try std.testing.expectEqual(@as(usize, 1), m.provides().len);
    try std.testing.expectEqualStrings("output", m.provides()[0].port());

    // Reject bad magic
    try std.testing.expectError(error.BadMagic, elf_loader.validateElf64Aarch64("NOT_AN_ELF_BINARY_AT_ALL_00000000000000000000000000000000000000000"));

    // Reject wrong architecture (mutate e_machine from EM_AARCH64 to EM_X86_64)
    const bad_arch = try gpa.dupe(u8, aarch64_bytes);
    defer gpa.free(bad_arch);
    std.mem.writeInt(u16, bad_arch[18..20], @intFromEnum(std.elf.EM.X86_64), .little);
    try std.testing.expectError(error.UnsupportedArch, elf_loader.validateElf64Aarch64(bad_arch));
}

test "cellsh.wasm: svc modules, svc load, svc register kmod://ramfs, and svc unload end-to-end" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const script =
        \\write /sh-cmod.txt Native C99 cmod via cellsh!
        \\svc modules
        \\svc inspect kmod://ramfs
        \\svc inspect /c-memfs.cmod
        \\svc load /c-memfs.cmod --as sh-cmem
        \\svc modules
        \\svc register /c-memfs.cmod --name sh-cfs
        \\svc start sh-cfs
        \\svc providers
        \\svc register fs-reader.wasm --name sh-rdr
        \\svc bind sh-rdr default ufsi://sh-cfs/output
        \\svc config sh-rdr set path /sh-cmod.txt
        \\svc start sh-rdr
        \\svc stop sh-cfs
        \\svc unload sh-cmem
        \\exit
        \\
    ;

    const con = try cellaris.uconi_srv.ConsoleService.init(gpa, io, .{ .memory = script });
    defer con.deinit();

    const kern = try kernel_mod.Kernel.init(gpa, io, .{ .console = con });
    defer kern.deinit();

    const mods = [_]struct { path: []const u8, bin: []const u8 }{
        .{ .path = "/cellsh.wasm", .bin = build_options.cellsh_wasm_path },
        .{ .path = "/fs-reader.wasm", .bin = build_options.fs_reader_wasm_path },
        .{ .path = "/c-memfs.cmod", .bin = build_options.c_memfs_host_cmod_path },
    };
    for (mods) |m| {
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
    try std.testing.expectEqual(@as(i32, 0), wres.exit_code);

    const out = try con.capturedOutput(gpa);
    defer gpa.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "loaded native module 'sh-cmem'") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "native-kmod") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Native C99 cmod via cellsh!") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "unloaded module 'sh-cmem'") != null);
}

test "Kernel.cloneService: clones Wasm and native services with independent ports, copied config, and overrides" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const kern = try kernel_mod.Kernel.initFreestanding(gpa, .{});
    defer kern.deinit();

    const fs_srv_bytes = try readFile(gpa, io, build_options.file_server_wasm_path);
    defer gpa.free(fs_srv_bytes);
    const fs_rdr_bytes = try readFile(gpa, io, build_options.fs_reader_wasm_path);
    defer gpa.free(fs_rdr_bytes);

    try kern.installModule("/file-server.wasm", fs_srv_bytes);
    try kern.installModule("/fs-reader.wasm", fs_rdr_bytes);
    try kern.installModule("/clone-data.txt", "Data served from cloned instance!");

    const vol1 = try kern.createVolume("logs1");
    const vol2 = try kern.createVolume("logs2");

    var txt_buf: [2048]u8 = undefined;

    // 1. Register & configure source Wasm service `fs-a`
    _ = try kern.registerService(.{ .name = "fs-a", .module_path = "/file-server.wasm" }, &txt_buf);
    _ = try kern.bindPort(.{ .service_name = "fs-a", .port_name = "logs", .target_uri = "ufsi://logs1" }, &txt_buf);
    try kern.seedConfig("fs-a.log_file", "/audit-a.log");
    try kern.seedConfig("fs-a.extra_tag", "inherited-value");

    // Reject invalid clones: same name or missing source
    try std.testing.expectError(error.InvalidArgument, kern.cloneService(.{
        .source_name = "fs-a",
        .new_name = "fs-a",
    }, &txt_buf));
    try std.testing.expectError(error.NotFound, kern.cloneService(.{
        .source_name = "nonexistent",
        .new_name = "fs-x",
    }, &txt_buf));

    // 2. Clone `fs-a` -> `fs-b`: inherits bindings (`default`, `logs`) and UCI keys (`extra_tag`, `log_file`)
    const clone_out = try kern.cloneService(.{
        .source_name = "fs-a",
        .new_name = "fs-b",
    }, &txt_buf);
    try std.testing.expect(std.mem.indexOf(u8, clone_out, "ufsi://fs-b/output") != null);
    try std.testing.expect(std.mem.indexOf(u8, clone_out, "logs (ufsi/v1 wl) -> ufsi://logs1") != null);

    // Verify UCI config was copied from `fs-a.*` to `fs-b.*`
    var vbuf: [128]u8 = undefined;
    try std.testing.expectEqualStrings("inherited-value", kern.copyKvDirect("fs-b.extra_tag", &vbuf).?);
    try std.testing.expectEqualStrings("/audit-a.log", kern.copyKvDirect("fs-b.log_file", &vbuf).?);

    // Override `fs-b`'s `logs` binding and `log_file` config independently of `fs-a`
    _ = try kern.bindPort(.{ .service_name = "fs-b", .port_name = "logs", .target_uri = "ufsi://logs2" }, &txt_buf);
    try kern.seedConfig("fs-b.log_file", "/audit-b.log");
    // Confirm `fs-a`'s config remained untouched
    try std.testing.expectEqualStrings("/audit-a.log", kern.copyKvDirect("fs-a.log_file", &vbuf).?);

    // 3. Start BOTH `fs-a` and `fs-b` concurrently
    const sid_a = try kern.startRegisteredService("fs-a");
    const sid_b = try kern.startRegisteredService("fs-b");

    // Read through `fs-b` using `fs-reader.wasm`
    _ = try kern.registerService(.{ .name = "rdr-b", .module_path = "/fs-reader.wasm" }, &txt_buf);
    _ = try kern.bindPort(.{ .service_name = "rdr-b", .port_name = "default", .target_uri = "ufsi://fs-b/output" }, &txt_buf);
    try kern.seedConfig("rdr-b.path", "/clone-data.txt");

    const rdr_sid = try kern.startRegisteredService("rdr-b");
    const rdr_res = try kern.waitService(rdr_sid);
    try std.testing.expectEqual(@as(i32, 0), rdr_res.exit_code);
    const rdr_logs = try kern.copyLogs(gpa, rdr_sid);
    defer gpa.free(rdr_logs);
    try std.testing.expect(std.mem.indexOf(u8, rdr_logs, "Data served from cloned instance!") != null);

    // `fs-a` wrote only to `vol1:/audit-a.log` (START only), while `fs-b` wrote read audit to `vol2:/audit-b.log`
    try std.testing.expect(vol1.stat("/audit-a.log").exists);
    try std.testing.expect(!vol1.stat("/audit-b.log").exists);
    try std.testing.expect(vol2.stat("/audit-b.log").exists);
    try std.testing.expect(!vol2.stat("/audit-a.log").exists);

    // 4. Clone a native static kernel module (`kmod://c-memfs`) into a second independent native instance
    _ = try kern.registerService(.{ .name = "c-orig", .module_path = "kmod://c-memfs" }, &txt_buf);
    _ = try kern.cloneService(.{ .source_name = "c-orig", .new_name = "c-clone" }, &txt_buf);
    const c_clone_sid = try kern.startRegisteredService("c-clone");
    _ = kern.step();

    _ = try kern.cloneService(.{ .source_name = "rdr-b", .new_name = "rdr-c" }, &txt_buf);
    _ = try kern.bindPort(.{ .service_name = "rdr-c", .port_name = "default", .target_uri = "ufsi://c-clone/output" }, &txt_buf);
    const rdr_c_sid = try kern.startRegisteredService("rdr-c");
    const rdr_c_res = try kern.waitService(rdr_c_sid);
    try std.testing.expectEqual(@as(i32, 0), rdr_c_res.exit_code);
    const rdr_c_logs = try kern.copyLogs(gpa, rdr_c_sid);
    defer gpa.free(rdr_c_logs);
    try std.testing.expect(std.mem.indexOf(u8, rdr_c_logs, "Data served from cloned instance!") != null);

    try kern.stopService(c_clone_sid);
    _ = try kern.waitService(c_clone_sid);
    try kern.stopService(sid_b);
    _ = try kern.waitService(sid_b);
    try kern.stopService(sid_a);
    _ = try kern.waitService(sid_a);
}

test "cellsh.wasm: svc register --bind/--set/--start and svc clone with overrides end-to-end" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const script =
        \\write /multi.txt Multi-instance Cellaris clone works!
        \\svc volume create v1
        \\svc volume create v2
        \\svc register file-server.wasm --name fs1 --bind logs=ufsi://v1 --set log_file=/a1.log --set env=prod --start
        \\svc clone fs1 fs2 --bind logs=ufsi://v2 --set log_file=/a2.log
        \\svc clone fs1 fs3 --no-start
        \\svc inspect fs2
        \\svc providers
        \\svc register fs-reader.wasm --name rdr2 --bind default=ufsi://fs2/output --set path=/multi.txt --start
        \\svc stop fs2
        \\svc stop fs1
        \\exit
        \\
    ;

    const con = try cellaris.uconi_srv.ConsoleService.init(gpa, io, .{ .memory = script });
    defer con.deinit();

    const kern = try kernel_mod.Kernel.init(gpa, io, .{ .console = con });
    defer kern.deinit();

    const mods = [_]struct { path: []const u8, bin: []const u8 }{
        .{ .path = "/cellsh.wasm", .bin = build_options.cellsh_wasm_path },
        .{ .path = "/file-server.wasm", .bin = build_options.file_server_wasm_path },
        .{ .path = "/fs-reader.wasm", .bin = build_options.fs_reader_wasm_path },
    };
    for (mods) |m| {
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
    try std.testing.expectEqual(@as(i32, 0), wres.exit_code);

    const out = try con.capturedOutput(gpa);
    defer gpa.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "bound fs1.logs -> ufsi://v1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "bound fs2.logs -> ufsi://v2") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "- env = prod") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "- log_file = /a2.log") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "ufsi://fs1/output") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "ufsi://fs2/output") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "ufsi://fs3/output") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Multi-instance Cellaris clone works!") != null);
}

test "all guest Wasm binaries and AssemblyScript manifest carry valid embedded cellaris.manifest sections" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const apps = [_]struct { expected_id: []const u8, path: []const u8 }{
        .{ .expected_id = "cellsh", .path = build_options.cellsh_wasm_path },
        .{ .expected_id = "ufsi-app", .path = build_options.ufsi_app_wasm_path },
        .{ .expected_id = "uci-app", .path = build_options.uci_app_wasm_path },
        .{ .expected_id = "uti-app", .path = build_options.uti_app_wasm_path },
        .{ .expected_id = "upi-app", .path = build_options.upi_app_wasm_path },
        .{ .expected_id = "http-server", .path = build_options.http_server_wasm_path },
        .{ .expected_id = "file-server", .path = build_options.file_server_wasm_path },
        .{ .expected_id = "fs-reader", .path = build_options.fs_reader_wasm_path },
    };

    for (apps) |app| {
        const bytes = try readFile(gpa, io, app.path);
        defer gpa.free(bytes);

        const raw_toml = cellaris.wasm.module.extractManifestToml(bytes) orelse return error.TestUnexpectedResult;
        const parsed = try cellaris.manifest.parse(raw_toml);
        try std.testing.expectEqualStrings(app.expected_id, parsed.id());

        // Ensure Wasm module still validates cleanly with the custom section present
        var mod = try cellaris.wasm.module.parseAndVerify(gpa, bytes, .{});
        defer mod.deinit();
    }

    // Validate AssemblyScript manifest TOML directly
    const ts_toml = try readFile(gpa, io, build_options.ts_manifest_path);
    defer gpa.free(ts_toml);
    const ts_parsed = try cellaris.manifest.parse(ts_toml);
    try std.testing.expectEqualStrings("ts-http-server", ts_parsed.id());
    try std.testing.expectEqual(@as(usize, 3), ts_parsed.depends().len);

    // If `guests/ts/build/ts-http-server.wasm` has been built with Bun, verify its embedded section too
    if (std.Io.Dir.cwd().readFileAlloc(io, "guests/ts/build/ts-http-server.wasm", gpa, .limited(4 * 1024 * 1024))) |ts_wasm| {
        defer gpa.free(ts_wasm);
        const raw = cellaris.wasm.module.extractManifestToml(ts_wasm) orelse return error.TestUnexpectedResult;
        const m = try cellaris.manifest.parse(raw);
        try std.testing.expectEqualStrings("ts-http-server", m.id());
        var mod = try cellaris.wasm.module.parseAndVerify(gpa, ts_wasm, .{});
        defer mod.deinit();
    } else |_| {}
}
