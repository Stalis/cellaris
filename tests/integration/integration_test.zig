//! Multi-process integration tests:
//! 1. Client and RAMFS operate as separate OS processes over Unix domain socket.
//! 2. Client and RAMFS operate as separate OS processes over TCP loopback.
//! 3. Same client API used in both scenarios.
//! 4. Service termination during an outstanding operation: client unblocks within
//!    a bounded timeout and reports `outcome_unknown` or failure rather than hanging.
const std = @import("std");
const cellaris = @import("cellaris");
const transport = cellaris.transport;
const ufsi_client = cellaris.ufsi_client;
const wire = cellaris.wire;
const build_options = @import("build_options");

const SpawnedServer = struct {
    child: std.process.Child,
    uri: []const u8,

    pub fn stop(s: *SpawnedServer, io: std.Io) void {
        s.child.kill(io);
    }
};

fn spawnBinary(
    gpa: std.mem.Allocator,
    io: std.Io,
    bin_path: []const u8,
    listen_arg: []const u8,
    extra_args: []const []const u8,
) !SpawnedServer {
    var argv: std.ArrayListUnmanaged([]const u8) = .empty;
    defer argv.deinit(gpa);
    try argv.append(gpa, bin_path);
    try argv.append(gpa, "--listen");
    try argv.append(gpa, listen_arg);
    for (extra_args) |a| try argv.append(gpa, a);

    var child = try std.process.spawn(io, .{
        .argv = argv.items,
        .stdout = .pipe,
        .stderr = .inherit,
    });
    errdefer child.kill(io);

    // Read the "READY <bound-uri>" line from child stdout.
    var stdout_buf: [256]u8 = undefined;
    var r = child.stdout.?.reader(io, &stdout_buf);
    const line = try r.interface.takeDelimiterExclusive('\n');

    if (!std.mem.startsWith(u8, line, "READY ")) {
        return error.ServerFailedToStart;
    }
    const uri = try gpa.dupe(u8, line["READY ".len..]);

    return .{ .child = child, .uri = uri };
}

fn spawnServer(
    gpa: std.mem.Allocator,
    io: std.Io,
    listen_arg: []const u8,
    extra_args: []const []const u8,
) !SpawnedServer {
    return spawnBinary(gpa, io, build_options.server_exe_path, listen_arg, extra_args);
}

fn runScenario(gpa: std.mem.Allocator, io: std.Io, uri: []const u8) !void {
    const ep = try transport.Endpoint.parse(uri, 1);
    var client = try ufsi_client.Client.connect(gpa, io, ep, .{});
    defer client.closeClient();

    const file_path = "/integration.txt";
    const payload = "Integration test payload over Cellaris protocol substrate.";

    // Stat missing
    const st0 = try client.stat(file_path, .none);
    try std.testing.expect(!st0.exists);

    // Open & write
    const h = try client.open(file_path, .read_write, .{ .create = true }, .none);
    const written = try client.writeChunk(h, 0, payload, .none);
    try std.testing.expectEqual(@as(u32, @intCast(payload.len)), written);

    // Read back in chunks
    var chunk: [16]u8 = undefined;
    var offset: u64 = 0;
    var total_read: usize = 0;
    while (true) {
        const res = try client.readChunk(h, offset, &chunk, .none);
        if (res.len == 0) break;
        total_read += res.len;
        offset += res.len;
        if (res.eof) break;
    }
    try std.testing.expectEqual(payload.len, total_read);

    // Whole-file read helper
    const whole = try client.readFile(gpa, file_path, 1024, .none);
    defer gpa.free(whole);
    try std.testing.expectEqualStrings(payload, whole);

    // Close
    try client.closeHandle(h, .none);

    // Stat again
    const st1 = try client.stat(file_path, .none);
    try std.testing.expect(st1.exists);
    try std.testing.expectEqual(@as(u64, @intCast(payload.len)), st1.size);
}

test "integration: separate-process RAMFS over Unix domain socket" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var rand: u64 = 0;
    io.random(std.mem.asBytes(&rand));
    var path_buf: [128]u8 = undefined;
    const sock_path = try std.fmt.bufPrint(&path_buf, "/tmp/cellaris-integ-{x}.sock#1", .{rand});

    var uri_buf: [160]u8 = undefined;
    const listen_arg = try std.fmt.bufPrint(&uri_buf, "unix:{s}", .{sock_path});

    var server = try spawnServer(gpa, io, listen_arg, &.{});
    defer {
        server.stop(io);
        gpa.free(server.uri);
    }

    try runScenario(gpa, io, server.uri);
}

test "integration: separate-process RAMFS over TCP loopback" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // Port 0 lets the OS assign an ephemeral port, printed back on READY line.
    var server = try spawnServer(gpa, io, "tcp:127.0.0.1:0#1", &.{});
    defer {
        server.stop(io);
        gpa.free(server.uri);
    }

    try runScenario(gpa, io, server.uri);
}

test "integration: service termination during outstanding operation does not hang" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // Start server with injected delay so the operation stays in-flight.
    var server = try spawnServer(gpa, io, "tcp:127.0.0.1:0#1", &.{ "--inject-delay-ms", "5000" });
    defer {
        server.stop(io);
        gpa.free(server.uri);
    }

    const ep = try transport.Endpoint.parse(server.uri, 1);
    var client = try ufsi_client.Client.connect(gpa, io, ep, .{});
    defer client.closeClient();

    // Submit an operation
    const op_id = try client.statAsync("/will-be-interrupted.txt");

    // Give it a few ms to be received and accepted by the server
    std.Io.sleep(io, std.Io.Duration.fromMilliseconds(25), .awake) catch {};

    // Kill the server process mid-flight
    server.stop(io);

    // Wait with a bounded timeout (2s); must unblock and NOT hang.
    const timeout = std.Io.Timeout{ .duration = .{ .raw = std.Io.Duration.fromSeconds(2), .clock = .awake } };
    const outcome = client.conn.wait(op_id, timeout) catch |err| {
        // Any explicit error (e.g. Canceled or Disconnected) is acceptable;
        // hanging forever would have failed with a harness timeout.
        try std.testing.expect(err != error.Timeout);
        return;
    };

    // The operation was accepted before kill, so on disconnect its local
    // outcome becomes outcome_unknown.
    try std.testing.expectEqual(cellaris.client_rt.Outcome.outcome_unknown, outcome);
}

test "integration: sandboxed Wasm guest talks to separate-process RAMFS over TCP" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var server = try spawnServer(gpa, io, "tcp:127.0.0.1:0#1", &.{});
    defer {
        server.stop(io);
        gpa.free(server.uri);
    }

    const wasm_bytes = try std.Io.Dir.cwd().readFileAlloc(io, build_options.ufsi_app_wasm_path, gpa, .limited(8 * 1024 * 1024));
    defer gpa.free(wasm_bytes);

    const ep = try transport.Endpoint.parse(server.uri, 1);
    const conn = try cellaris.client_rt.Connection.connect(gpa, io, ep, .{});
    defer conn.close();

    var host_env = cellaris.exec_host.Host.init(gpa, .{ .log_enabled = true });
    defer host_env.deinit();
    _ = try host_env.grantCapability(.{
        .interface = cellaris.ufsi.interface_id,
        .interface_version = cellaris.ufsi.version,
        .target = .{ .connection = conn },
    });

    const res = try cellaris.wasm.execute(gpa, wasm_bytes, &host_env, .{}, .{ .fuel = 5_000_000 });
    try std.testing.expectEqual(@as(i32, 0), res.exit_code);
    try std.testing.expect(std.mem.indexOf(u8, host_env.capturedLogs(), "Wasm guest completed successfully!") != null);

    // Independently verify from a native client that the Wasm guest wrote the file on the remote daemon.
    var verifier = try ufsi_client.Client.connect(gpa, io, ep, .{});
    defer verifier.closeClient();
    const content = try verifier.readFile(gpa, "/wasm-hello.txt", 1024, .none);
    defer gpa.free(content);
    try std.testing.expectEqualStrings("Hello from sandboxed Cellaris WebAssembly guest!", content);
}

test "integration: authenticated UCI config-server enforces isolation over TCP for native & Wasm clients" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const secret = "integration-cluster-secret";
    const auth_key = cellaris.auth.deriveKey(secret);
    const wrong_key = cellaris.auth.deriveKey("wrong-secret");

    var server = try spawnBinary(
        gpa,
        io,
        build_options.config_server_exe_path,
        "tcp:127.0.0.1:0#2",
        &.{ "--auth-secret", secret, "--seed", "app_beta.secret=super-secret-value" },
    );
    defer {
        server.stop(io);
        gpa.free(server.uri);
    }

    const ep = try transport.Endpoint.parse(server.uri, 2);

    // 1. Unauthenticated client is rejected before execution
    {
        var unauth = try cellaris.uci_client.Client.connect(gpa, io, ep, .{});
        defer unauth.closeClient();
        try std.testing.expectError(error.Unauthenticated, unauth.get(gpa, "app_beta.secret", .none));

        // Forged token signed with wrong key is rejected
        const forged = try cellaris.auth.mintToken(&wrong_key, .{
            .interface = .uci,
            .interface_version = 1,
            .subject = "hacker",
            .scope = "*",
            .rights = cellaris.auth.Rights.all,
        });
        try std.testing.expectError(error.PermissionDenied, unauth.authenticate(&forged, .none));
    }

    // 2. Sandboxed Wasm guest authenticated as app_alpha talks to config-server over TCP
    {
        const wasm_bytes = try std.Io.Dir.cwd().readFileAlloc(io, build_options.uci_app_wasm_path, gpa, .limited(8 * 1024 * 1024));
        defer gpa.free(wasm_bytes);

        const conn = try cellaris.client_rt.Connection.connect(gpa, io, ep, .{});
        defer conn.close();
        const alpha_tok = try cellaris.auth.mintToken(&auth_key, .{
            .token_id = 10,
            .interface = .uci,
            .interface_version = 1,
            .subject = "app_alpha",
            .scope = "app_alpha.",
            .rights = cellaris.auth.Rights.read_write,
        });
        try conn.authenticate(&alpha_tok, .none);

        var host_env = cellaris.exec_host.Host.init(gpa, .{ .log_enabled = true });
        defer host_env.deinit();
        _ = try host_env.grantCapability(.{
            .interface = cellaris.uci.interface_id,
            .interface_version = cellaris.uci.version,
            .target = .{ .connection = conn },
        });

        const res = try cellaris.wasm.execute(gpa, wasm_bytes, &host_env, .{}, .{ .fuel = 5_000_000 });
        try std.testing.expectEqual(@as(i32, 0), res.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, host_env.capturedLogs(), "UCI Wasm guest completed successfully!") != null);
    }

    // 3. Admin client verifies both namespaces on the daemon
    {
        var admin = try cellaris.uci_client.Client.connect(gpa, io, ep, .{});
        defer admin.closeClient();
        const admin_tok = try cellaris.auth.mintToken(&auth_key, .{
            .token_id = 99,
            .interface = .uci,
            .interface_version = 1,
            .subject = "system.admin",
            .scope = "*",
            .rights = cellaris.auth.Rights.all,
        });
        try admin.authenticate(&admin_tok, .none);

        const alpha_val = (try admin.get(gpa, "app_alpha.ui.theme", .none)).?;
        defer gpa.free(alpha_val);
        try std.testing.expectEqualStrings("dark", alpha_val);

        const beta_val = (try admin.get(gpa, "app_beta.secret", .none)).?;
        defer gpa.free(beta_val);
        try std.testing.expectEqualStrings("super-secret-value", beta_val);
    }
}

fn httpGet(gpa: std.mem.Allocator, io: std.Io, port: u16, path: []const u8) ![]u8 {
    const ip = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    const stream = try cellaris.tcp_transport.connect(io, ip);
    defer stream.close(io);

    var wbuf: [512]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.print("GET {s} HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nConnection: close\r\n\r\n", .{ path, port });
    try w.interface.flush();

    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(gpa);
    var rbuf: [2048]u8 = undefined;
    while (true) {
        var iov = [_][]u8{&rbuf};
        const n = stream.read(io, &iov) catch break;
        if (n == 0) break;
        try out.appendSlice(gpa, rbuf[0..n]);
    }
    return out.toOwnedSlice(gpa);
}

test "integration: sandboxed Wasm HTTP/1.1 server combining UNI + UFSI + UCI + UTI goroutines" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const key = cellaris.auth.deriveKey("http-integ-secret");

    const wasm_bytes = try std.Io.Dir.cwd().readFileAlloc(io, build_options.http_server_wasm_path, gpa, .limited(8 * 1024 * 1024));
    defer gpa.free(wasm_bytes);

    // 1. Setup RAMFS (UFSI v1)
    var fs = cellaris.ramfs.RamFs.init(gpa, io, .{});
    defer fs.deinit();
    const LocalFsCtx = struct {
        fs: *cellaris.ramfs.RamFs,
        session: cellaris.ramfs.SessionState = undefined,
        fn dispatch(ptr: *anyopaque, op: u16, payload: []const u8, out: []u8) wire.DispatchResult {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.fs.handle(&self.session, op, payload, out);
        }
    };
    var fs_ctx: LocalFsCtx = .{ .fs = &fs };
    fs.initSession(&fs_ctx.session);
    defer fs.deinitSession(&fs_ctx.session);
    var fs_ep = try cellaris.exec_host.LocalEndpoint.init(gpa, &fs_ctx, LocalFsCtx.dispatch, 32);
    defer fs_ep.deinit();

    // 2. Setup KvConfig (UCI v1) scoped to "webapp."
    var kv = cellaris.kvconfig.KvConfig.init(gpa, io, .{});
    defer kv.deinit();
    try kv.seed("webapp.host", "127.0.0.1");
    try kv.seed("webapp.port", "0");
    try kv.seed("webapp.title", "Cellaris Live Web");
    try kv.seed("webapp.max_requests", "4");

    const LocalKvCtx = struct {
        store: *cellaris.kvconfig.KvConfig,
        session: cellaris.kvconfig.SessionState = undefined,
        fn dispatch(ptr: *anyopaque, op: u16, payload: []const u8, out: []u8) wire.DispatchResult {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.store.handle(&self.session, op, payload, out);
        }
    };
    var kv_ctx: LocalKvCtx = .{ .store = &kv };
    kv.initSession(&kv_ctx.session);
    defer kv.deinitSession(&kv_ctx.session);
    const kv_tok = try cellaris.auth.mintToken(&key, .{
        .interface = .uci,
        .interface_version = 1,
        .subject = "webapp",
        .scope = "webapp.",
        .rights = cellaris.auth.Rights.read_only,
    });
    kv.onAuthenticated(&kv_ctx.session, try cellaris.auth.verifyToken(&key, &kv_tok, .uci, 1, 0));
    var kv_ep = try cellaris.exec_host.LocalEndpoint.init(gpa, &kv_ctx, LocalKvCtx.dispatch, 32);
    defer kv_ep.deinit();

    // 3. Setup async NetService (UNI v1) scoped to "tcp:127.0.0.1:"
    const net_tok = try cellaris.auth.mintToken(&key, .{
        .interface = .uni,
        .interface_version = 1,
        .subject = "webapp",
        .scope = "tcp:127.0.0.1:",
        .rights = cellaris.auth.Rights.read_write,
    });
    const net_principal = try cellaris.auth.verifyToken(&key, &net_tok, .uni, 1, 0);
    const net_srv = try cellaris.netd.NetService.init(gpa, io, .{
        .principal = net_principal,
        .require_auth = true,
    });
    defer net_srv.deinit();

    // 4. Grant all capabilities to the sandboxed Wasm host
    var host_env = cellaris.exec_host.Host.init(gpa, .{ .log_enabled = true });
    defer host_env.deinit();
    _ = try host_env.grantCapability(.{
        .interface = cellaris.ufsi.interface_id,
        .interface_version = cellaris.ufsi.version,
        .target = .{ .local = &fs_ep },
    });
    _ = try host_env.grantCapability(.{
        .interface = cellaris.uci.interface_id,
        .interface_version = cellaris.uci.version,
        .target = .{ .local = &kv_ep },
    });
    _ = try host_env.grantCapability(.{
        .interface = cellaris.uni.interface_id,
        .interface_version = cellaris.uni.version,
        .target = .{ .async_local = net_srv.asyncEndpoint() },
    });

    // Run Wasm HTTP server in a concurrent host task (unlimited lifetime fuel, 4096 quantum)
    const ServerRunner = struct {
        fn run(a: std.mem.Allocator, bytes: []const u8, h: *cellaris.exec_host.Host, io_inst: std.Io) cellaris.wasm.ScheduledExecError!cellaris.scheduler.RunStats {
            return cellaris.wasm.executeScheduled(a, bytes, h, .{}, .{ .fuel = null }, .{
                .quantum = 4096,
                .virtual_clock = true,
                .io = io_inst,
            });
        }
    };
    var srv_future = try io.concurrent(ServerRunner.run, .{ gpa, wasm_bytes, &host_env, io });

    // Wait for server to bind ephemeral TCP port
    var port: u16 = 0;
    var tries: usize = 0;
    while (tries < 200) : (tries += 1) {
        port = net_srv.last_bound_port.load(.acquire);
        if (port != 0) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expect(port != 0);

    // Fire 4 real HTTP/1.1 requests over TCP!
    {
        const r1 = try httpGet(gpa, io, port, "/");
        defer gpa.free(r1);
        try std.testing.expect(std.mem.startsWith(u8, r1, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, r1, "<h1>Cellaris Live Web</h1>") != null);
        try std.testing.expect(std.mem.indexOf(u8, r1, "X-Powered-By: Cellaris-Wasm") != null);
    }
    {
        const r2 = try httpGet(gpa, io, port, "/api/info");
        defer gpa.free(r2);
        try std.testing.expect(std.mem.startsWith(u8, r2, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, r2, "\"server\":\"Cellaris Live Web\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, r2, "\"scope\":\"webapp.\"") != null);
    }
    {
        const r3 = try httpGet(gpa, io, port, "/health");
        defer gpa.free(r3);
        try std.testing.expect(std.mem.startsWith(u8, r3, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, r3, "\r\n\r\nok\n"));
    }
    {
        const r4 = try httpGet(gpa, io, port, "/missing.txt");
        defer gpa.free(r4);
        try std.testing.expect(std.mem.startsWith(u8, r4, "HTTP/1.1 404 Not Found\r\n"));
    }

    // Server should cleanly exit after serving max_requests=4!
    const stats = try srv_future.await(io);
    try std.testing.expectEqual(@as(i32, 0), stats.exit_code);
    try std.testing.expectEqual(@as(u32, 5), stats.goroutines_spawned); // main + 4 HTTP conn goroutines
}

test "integration: AssemblyScript (TypeScript) Wasm HTTP/1.1 server over real TCP" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const key = cellaris.auth.deriveKey("ts-http-integ-secret");

    const wasm_bytes = std.Io.Dir.cwd().readFileAlloc(io, "guests/ts/build/ts-http-server.wasm", gpa, .limited(8 * 1024 * 1024)) catch {
        // Skip gracefully if `bun run --cwd guests/ts build` has not been run.
        return error.SkipZigTest;
    };
    defer gpa.free(wasm_bytes);

    // 1. Setup RAMFS (UFSI v1)
    var fs = cellaris.ramfs.RamFs.init(gpa, io, .{});
    defer fs.deinit();
    const LocalFsCtx = struct {
        fs: *cellaris.ramfs.RamFs,
        session: cellaris.ramfs.SessionState = undefined,
        fn dispatch(ptr: *anyopaque, op: u16, payload: []const u8, out: []u8) wire.DispatchResult {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.fs.handle(&self.session, op, payload, out);
        }
    };
    var fs_ctx: LocalFsCtx = .{ .fs = &fs };
    fs.initSession(&fs_ctx.session);
    defer fs.deinitSession(&fs_ctx.session);
    var fs_ep = try cellaris.exec_host.LocalEndpoint.init(gpa, &fs_ctx, LocalFsCtx.dispatch, 32);
    defer fs_ep.deinit();

    // 2. Setup KvConfig (UCI v1) scoped to "tsweb."
    var kv = cellaris.kvconfig.KvConfig.init(gpa, io, .{});
    defer kv.deinit();
    try kv.seed("tsweb.host", "127.0.0.1");
    try kv.seed("tsweb.port", "0");
    try kv.seed("tsweb.title", "Cellaris TypeScript Web");
    try kv.seed("tsweb.max_requests", "4");

    const LocalKvCtx = struct {
        store: *cellaris.kvconfig.KvConfig,
        session: cellaris.kvconfig.SessionState = undefined,
        fn dispatch(ptr: *anyopaque, op: u16, payload: []const u8, out: []u8) wire.DispatchResult {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.store.handle(&self.session, op, payload, out);
        }
    };
    var kv_ctx: LocalKvCtx = .{ .store = &kv };
    kv.initSession(&kv_ctx.session);
    defer kv.deinitSession(&kv_ctx.session);
    const kv_tok = try cellaris.auth.mintToken(&key, .{
        .interface = .uci,
        .interface_version = 1,
        .subject = "tsweb",
        .scope = "tsweb.",
        .rights = cellaris.auth.Rights.read_only,
    });
    kv.onAuthenticated(&kv_ctx.session, try cellaris.auth.verifyToken(&key, &kv_tok, .uci, 1, 0));
    var kv_ep = try cellaris.exec_host.LocalEndpoint.init(gpa, &kv_ctx, LocalKvCtx.dispatch, 32);
    defer kv_ep.deinit();

    // 3. Setup async NetService (UNI v1) scoped to "tcp:127.0.0.1:"
    const net_tok = try cellaris.auth.mintToken(&key, .{
        .interface = .uni,
        .interface_version = 1,
        .subject = "tsweb",
        .scope = "tcp:127.0.0.1:",
        .rights = cellaris.auth.Rights.read_write,
    });
    const net_principal = try cellaris.auth.verifyToken(&key, &net_tok, .uni, 1, 0);
    const net_srv = try cellaris.netd.NetService.init(gpa, io, .{
        .principal = net_principal,
        .require_auth = true,
    });
    defer net_srv.deinit();

    var host_env = cellaris.exec_host.Host.init(gpa, .{ .log_enabled = true });
    defer host_env.deinit();
    _ = try host_env.grantCapability(.{
        .interface = cellaris.ufsi.interface_id,
        .interface_version = cellaris.ufsi.version,
        .target = .{ .local = &fs_ep },
    });
    _ = try host_env.grantCapability(.{
        .interface = cellaris.uci.interface_id,
        .interface_version = cellaris.uci.version,
        .target = .{ .local = &kv_ep },
    });
    _ = try host_env.grantCapability(.{
        .interface = cellaris.uni.interface_id,
        .interface_version = cellaris.uni.version,
        .target = .{ .async_local = net_srv.asyncEndpoint() },
    });

    const ServerRunner = struct {
        fn run(a: std.mem.Allocator, bytes: []const u8, h: *cellaris.exec_host.Host, io_inst: std.Io) cellaris.wasm.ScheduledExecError!cellaris.scheduler.RunStats {
            return cellaris.wasm.executeScheduled(a, bytes, h, .{}, .{ .fuel = null }, .{
                .quantum = 4096,
                .virtual_clock = true,
                .io = io_inst,
            });
        }
    };
    var srv_future = try io.concurrent(ServerRunner.run, .{ gpa, wasm_bytes, &host_env, io });

    var port: u16 = 0;
    var tries: usize = 0;
    while (tries < 200) : (tries += 1) {
        port = net_srv.last_bound_port.load(.acquire);
        if (port != 0) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expect(port != 0);

    {
        const r1 = try httpGet(gpa, io, port, "/");
        defer gpa.free(r1);
        try std.testing.expect(std.mem.startsWith(u8, r1, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, r1, "<h1>Cellaris TypeScript Web</h1>") != null);
        try std.testing.expect(std.mem.indexOf(u8, r1, "X-Powered-By: Cellaris-AssemblyScript") != null);
    }
    {
        const r2 = try httpGet(gpa, io, port, "/api/info");
        defer gpa.free(r2);
        try std.testing.expect(std.mem.startsWith(u8, r2, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, r2, "\"lang\":\"AssemblyScript\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, r2, "\"scope\":\"tsweb.\"") != null);
    }
    {
        const r3 = try httpGet(gpa, io, port, "/health");
        defer gpa.free(r3);
        try std.testing.expect(std.mem.endsWith(u8, r3, "\r\n\r\nok\n"));
    }
    {
        const r4 = try httpGet(gpa, io, port, "/missing.txt");
        defer gpa.free(r4);
        try std.testing.expect(std.mem.startsWith(u8, r4, "HTTP/1.1 404 Not Found\r\n"));
    }

    const stats = try srv_future.await(io);
    try std.testing.expectEqual(@as(i32, 0), stats.exit_code);
    try std.testing.expectEqual(@as(u32, 5), stats.goroutines_spawned);
}

test "integration: Kernel manages HTTP server as a supervised daemon service via UPI" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const kern = try cellaris.kernel.Kernel.init(gpa, io, .{});
    defer kern.deinit();
    try kern.startBackgroundPump(io);
    defer kern.stopBackgroundPump();

    const http_wasm = try std.Io.Dir.cwd().readFileAlloc(io, build_options.http_server_wasm_path, gpa, .limited(8 * 1024 * 1024));
    defer gpa.free(http_wasm);
    try kern.installModule("/http-server.wasm", http_wasm);

    try kern.seedConfig("webd.host", "127.0.0.1");
    try kern.seedConfig("webd.port", "0");
    try kern.seedConfig("webd.title", "Kernel-Managed Daemon");
    try kern.seedConfig("webd.max_requests", "0"); // run forever until UPI.STOP!

    const sid = try kern.spawnService(.{
        .kind = .daemon,
        .restart_policy = .on_failure,
        .fuel = 0, // unlimited lifetime fuel
        .name = "webd",
        .module_path = "/http-server.wasm",
        .grants = &.{
            .{ .interface = .ufsi, .rights = cellaris.auth.Rights.read_write, .scope = "*" },
            .{ .interface = .uci, .rights = cellaris.auth.Rights.read_only, .scope = "webd." },
            .{ .interface = .uni, .rights = cellaris.auth.Rights.read_write, .scope = "tcp:127.0.0.1:" },
        },
    });

    // Wait for daemon to bind ephemeral TCP port
    var port: u16 = 0;
    var tries: usize = 0;
    while (tries < 200) : (tries += 1) {
        port = kern.getBoundPort(sid);
        if (port != 0) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expect(port != 0);

    // Hit the kernel-managed HTTP daemon with real TCP requests
    {
        const r1 = try httpGet(gpa, io, port, "/");
        defer gpa.free(r1);
        try std.testing.expect(std.mem.indexOf(u8, r1, "<h1>Kernel-Managed Daemon</h1>") != null);
    }
    {
        const r2 = try httpGet(gpa, io, port, "/api/info");
        defer gpa.free(r2);
        try std.testing.expect(std.mem.indexOf(u8, r2, "\"server\":\"Kernel-Managed Daemon\"") != null);
    }

    // Verify live kernel log capture while daemon is still running
    const live_logs = try kern.copyLogs(gpa, sid);
    defer gpa.free(live_logs);
    try std.testing.expect(std.mem.indexOf(u8, live_logs, "GET /api/info") != null);

    // Gracefully stop the long-lived daemon via kernel UPI.STOP
    try kern.stopService(sid);
    const wres = try kern.waitService(sid);
    try std.testing.expectEqual(cellaris.upi.ServiceState.killed, wres.state);
}
