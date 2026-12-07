//! Cellaris Sandboxed WebAssembly Executor (`cellaris-exec`).
//!
//! Loads a `.wasm` binary, strictly verifies that it imports ONLY the Cellaris
//! Host ABI (rejecting WASI, POSIX, or arbitrary host functions), mints
//! scoped capability tokens for authenticated services (such as UCI), binds
//! explicitly granted capabilities, and runs `_start`.
//!
//! Usage:
//!   cellaris-exec <module.wasm>
//!       [--cap ufsi=<uri>] [--cap uci=<uri>]
//!       [--in-memory-ramfs] [--in-memory-kv]
//!       [--subject <app>] [--scope <prefix>] [--rights <rwdla>]
//!       [--auth-secret <secret>] [--fuel <N>]
const std = @import("std");
const Io = std.Io;
const cellaris = @import("cellaris");
const wire = cellaris.wire;
const auth = cellaris.auth;
const ufsi = cellaris.ufsi;
const uni = cellaris.uni;
const uci = cellaris.uci;
const transport = cellaris.transport;
const client_rt = cellaris.client_rt;
const ramfs = cellaris.ramfs;
const kvconfig = cellaris.kvconfig;
const netd = cellaris.netd;
const exec_host = cellaris.exec_host;
const wasm = cellaris.wasm;

const LocalRamFsCtx = struct {
    fs: *ramfs.RamFs,
    session: ramfs.SessionState = undefined,

    fn dispatch(ctx_ptr: *anyopaque, opcode: u16, payload: []const u8, out: []u8) wire.DispatchResult {
        const self: *LocalRamFsCtx = @ptrCast(@alignCast(ctx_ptr));
        return self.fs.handle(&self.session, opcode, payload, out);
    }
};

const LocalKvCtx = struct {
    store: *kvconfig.KvConfig,
    session: kvconfig.SessionState = undefined,

    fn dispatch(ctx_ptr: *anyopaque, opcode: u16, payload: []const u8, out: []u8) wire.DispatchResult {
        const self: *LocalKvCtx = @ptrCast(@alignCast(ctx_ptr));
        return self.store.handle(&self.session, opcode, payload, out);
    }
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;

    const args = try init.minimal.args.toSlice(arena);

    var stdout_buf: [1024]u8 = undefined;
    var stdout_w = Io.File.stdout().writer(io, &stdout_buf);
    const out = &stdout_w.interface;

    if (args.len < 2) {
        try out.print(
            \\Usage: cellaris-exec <module.wasm> [options]
            \\  --cap ufsi=<uri>       Grant UFSI v1 capability over Unix/TCP
            \\  --cap uci=<uri>        Grant authenticated UCI v1 capability over Unix/TCP
            \\  --in-memory-ramfs      Grant in-process RAMFS (UFSI v1) capability
            \\  --in-memory-kv         Grant in-process KvConfig (UCI v1) capability
            \\  --seed-kv <k>=<v>      Pre-seed key/value in --in-memory-kv (repeatable)
            \\  --net-scope <scope>    Grant UNI v1 TCP capability restricted to scope (e.g. tcp:127.0.0.1:8080)
            \\  --subject <name>       Principal identity for minted tokens (default: app_alpha)
            \\  --scope <prefix>       Authorized key prefix (default: <subject>.)
            \\  --rights <rwdla>       Token rights bitmask (default: rwdl)
            \\  --auth-secret <secret> Cluster secret used to sign tokens (default: cellaris-dev-secret)
            \\  --no-uti               Disable UTI v1 goroutine scheduler capability
            \\  --quantum <N>          Fuel quantum per goroutine turn (default: 4096)
            \\  --real-clock           Use real wall-clock sleep for UTI.SLEEP (default: virtual clock)
            \\  --fuel <N>             Wasm instruction budget (default: 50000000)
            \\  --unlimited-fuel       Disable lifetime fuel cap (for long-lived servers)
            \\
        , .{});
        try out.flush();
        return;
    }

    const wasm_path = args[1];
    var ufsi_uris: std.ArrayListUnmanaged([]const u8) = .empty;
    var uci_uris: std.ArrayListUnmanaged([]const u8) = .empty;
    var kv_seeds: std.ArrayListUnmanaged([]const u8) = .empty;
    var use_local_ramfs = false;
    var use_local_kv = false;
    var net_scope: ?[]const u8 = null;
    var subject: []const u8 = "app_alpha";
    var explicit_scope: ?[]const u8 = null;
    var rights_str: []const u8 = "rwdl";
    var secret: []const u8 = "cellaris-dev-secret";
    var fuel: ?u64 = 50_000_000;
    var enable_uti = true;
    var quantum: u64 = 4096;
    var real_clock = false;

    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--cap") and i + 1 < args.len) {
            i += 1;
            const spec = args[i];
            if (std.mem.startsWith(u8, spec, "ufsi=")) {
                try ufsi_uris.append(arena, spec["ufsi=".len..]);
            } else if (std.mem.startsWith(u8, spec, "uci=")) {
                try uci_uris.append(arena, spec["uci=".len..]);
            } else {
                try out.print("Unknown capability spec: {s} (expected ufsi=<uri> or uci=<uri>)\n", .{spec});
                try out.flush();
                return error.InvalidCapabilitySpec;
            }
        } else if (std.mem.eql(u8, args[i], "--in-memory-ramfs")) {
            use_local_ramfs = true;
        } else if (std.mem.eql(u8, args[i], "--in-memory-kv")) {
            use_local_kv = true;
        } else if (std.mem.eql(u8, args[i], "--seed-kv") and i + 1 < args.len) {
            i += 1;
            try kv_seeds.append(arena, args[i]);
        } else if (std.mem.eql(u8, args[i], "--net-scope") and i + 1 < args.len) {
            i += 1;
            net_scope = args[i];
        } else if (std.mem.eql(u8, args[i], "--subject") and i + 1 < args.len) {
            i += 1;
            subject = args[i];
        } else if (std.mem.eql(u8, args[i], "--scope") and i + 1 < args.len) {
            i += 1;
            explicit_scope = args[i];
        } else if (std.mem.eql(u8, args[i], "--rights") and i + 1 < args.len) {
            i += 1;
            rights_str = args[i];
        } else if (std.mem.eql(u8, args[i], "--auth-secret") and i + 1 < args.len) {
            i += 1;
            secret = args[i];
        } else if (std.mem.eql(u8, args[i], "--no-uti")) {
            enable_uti = false;
        } else if (std.mem.eql(u8, args[i], "--quantum") and i + 1 < args.len) {
            i += 1;
            quantum = try std.fmt.parseInt(u64, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--real-clock")) {
            real_clock = true;
        } else if (std.mem.eql(u8, args[i], "--fuel") and i + 1 < args.len) {
            i += 1;
            fuel = try std.fmt.parseInt(u64, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--unlimited-fuel")) {
            fuel = null;
        }
    }

    const scope = explicit_scope orelse try std.fmt.allocPrint(arena, "{s}.", .{subject});
    const rights = try auth.Rights.parseString(rights_str);
    const auth_key = auth.deriveKey(secret);

    const wasm_bytes = try Io.Dir.cwd().readFileAlloc(io, wasm_path, gpa, .limited(8 * 1024 * 1024));
    defer gpa.free(wasm_bytes);

    var host_env = exec_host.Host.init(gpa, .{ .log_enabled = true, .log_writer = out });
    defer host_env.deinit();

    // Connect remote/local URI capabilities
    var conns: std.ArrayListUnmanaged(*client_rt.Connection) = .empty;
    defer {
        for (conns.items) |c| c.close();
        conns.deinit(gpa);
    }
    for (ufsi_uris.items) |uri| {
        const ep = try transport.Endpoint.parse(uri, 1);
        const conn = try client_rt.Connection.connect(gpa, io, ep, .{});
        try conns.append(gpa, conn);
        const cap_id = try host_env.grantCapability(.{
            .interface = ufsi.interface_id,
            .interface_version = ufsi.version,
            .target = .{ .connection = conn },
        });
        try out.print("[cellaris-exec] granted cap={d} -> UFSI v1 ({s})\n", .{ cap_id, uri });
    }
    for (uci_uris.items) |uri| {
        const ep = try transport.Endpoint.parse(uri, 2);
        const conn = try client_rt.Connection.connect(gpa, io, ep, .{});
        try conns.append(gpa, conn);
        const tok = try auth.mintToken(&auth_key, .{
            .token_id = 1,
            .interface = uci.interface_id,
            .interface_version = uci.version,
            .subject = subject,
            .scope = scope,
            .rights = rights,
        });
        try conn.authenticate(&tok, .none);
        const cap_id = try host_env.grantCapability(.{
            .interface = uci.interface_id,
            .interface_version = uci.version,
            .target = .{ .connection = conn },
        });
        try out.print("[cellaris-exec] granted cap={d} -> UCI v1 ({s}, subject={s}, scope={s})\n", .{
            cap_id, uri, subject, scope,
        });
    }

    // Optional in-process RAMFS capability
    var local_fs: ?ramfs.RamFs = null;
    var local_ramfs_ctx: LocalRamFsCtx = undefined;
    var local_ramfs_ep: ?exec_host.LocalEndpoint = null;
    defer {
        if (local_ramfs_ep) |*ep| ep.deinit();
        if (local_fs) |*fs| {
            fs.deinitSession(&local_ramfs_ctx.session);
            fs.deinit();
        }
    }
    if (use_local_ramfs) {
        local_fs = ramfs.RamFs.init(gpa, io, .{});
        local_ramfs_ctx = .{ .fs = &local_fs.? };
        local_fs.?.initSession(&local_ramfs_ctx.session);
        local_ramfs_ep = try exec_host.LocalEndpoint.init(gpa, &local_ramfs_ctx, LocalRamFsCtx.dispatch, 32);
        const cap_id = try host_env.grantCapability(.{
            .interface = ufsi.interface_id,
            .interface_version = ufsi.version,
            .target = .{ .local = &local_ramfs_ep.? },
        });
        try out.print("[cellaris-exec] granted cap={d} -> UFSI v1 (in-memory RAMFS)\n", .{cap_id});
    }

    // Optional in-process KvConfig capability (pre-seeded with another app's secret to demonstrate isolation)
    var local_kv: ?kvconfig.KvConfig = null;
    var local_kv_ctx: LocalKvCtx = undefined;
    var local_kv_ep: ?exec_host.LocalEndpoint = null;
    defer {
        if (local_kv_ep) |*ep| ep.deinit();
        if (local_kv) |*kv| {
            kv.deinitSession(&local_kv_ctx.session);
            kv.deinit();
        }
    }
    if (use_local_kv) {
        local_kv = kvconfig.KvConfig.init(gpa, io, .{});
        try local_kv.?.seed("app_beta.secret", "beta-private-api-key");
        for (kv_seeds.items) |kv_str| {
            if (std.mem.indexOfScalar(u8, kv_str, '=')) |eq| {
                try local_kv.?.seed(kv_str[0..eq], kv_str[eq + 1 ..]);
            }
        }
        local_kv_ctx = .{ .store = &local_kv.? };
        local_kv.?.initSession(&local_kv_ctx.session);

        const tok = try auth.mintToken(&auth_key, .{
            .token_id = 1,
            .interface = uci.interface_id,
            .interface_version = uci.version,
            .subject = subject,
            .scope = scope,
            .rights = rights,
        });
        const principal = try auth.verifyToken(&auth_key, &tok, uci.interface_id, uci.version, 0);
        local_kv.?.onAuthenticated(&local_kv_ctx.session, principal);

        local_kv_ep = try exec_host.LocalEndpoint.init(gpa, &local_kv_ctx, LocalKvCtx.dispatch, 32);
        const cap_id = try host_env.grantCapability(.{
            .interface = uci.interface_id,
            .interface_version = uci.version,
            .target = .{ .local = &local_kv_ep.? },
        });
        try out.print("[cellaris-exec] granted cap={d} -> UCI v1 (in-memory KvConfig, subject={s}, scope={s})\n", .{
            cap_id, subject, scope,
        });
    }

    // Optional UNI v1 TCP networking capability
    var net_srv: ?*netd.NetService = null;
    defer if (net_srv) |ns| ns.deinit();
    if (net_scope) |nscope| {
        const net_tok = try auth.mintToken(&auth_key, .{
            .token_id = 2,
            .interface = uni.interface_id,
            .interface_version = uni.version,
            .subject = subject,
            .scope = nscope,
            .rights = rights,
        });
        const net_principal = try auth.verifyToken(&auth_key, &net_tok, uni.interface_id, uni.version, 0);
        net_srv = try netd.NetService.init(gpa, io, .{
            .principal = net_principal,
            .require_auth = true,
        });
        const cap_id = try host_env.grantCapability(.{
            .interface = uni.interface_id,
            .interface_version = uni.version,
            .target = .{ .async_local = net_srv.?.asyncEndpoint() },
        });
        try out.print("[cellaris-exec] granted cap={d} -> UNI v1 (netd, subject={s}, scope={s})\n", .{
            cap_id, subject, nscope,
        });
    }

    try out.print("[cellaris-exec] verifying & executing {s} (fuel={?d}, uti={})...\n", .{ wasm_path, fuel, enable_uti });
    try out.flush();

    if (enable_uti) {
        const stats = wasm.executeScheduled(gpa, wasm_bytes, &host_env, .{}, .{ .fuel = fuel }, .{
            .quantum = quantum,
            .virtual_clock = !real_clock,
            .io = io,
        }) catch |err| {
            try out.print("[cellaris-exec] REJECTED / TRAPPED: {s}\n", .{@errorName(err)});
            try out.flush();
            return err;
        };
        try out.print("[cellaris-exec] exit_code={d} goroutines={d} switches={d} instructions={d} fuel_left={d}\n", .{
            stats.exit_code, stats.goroutines_spawned, stats.context_switches, stats.instructions_executed, stats.fuel_remaining,
        });
    } else {
        const res = wasm.execute(gpa, wasm_bytes, &host_env, .{}, .{ .fuel = fuel }) catch |err| {
            try out.print("[cellaris-exec] REJECTED / TRAPPED: {s}\n", .{@errorName(err)});
            try out.flush();
            return err;
        };
        try out.print("[cellaris-exec] exit_code={d} instructions={d} fuel_left={d}\n", .{
            res.exit_code, res.instructions_executed, res.fuel_remaining,
        });
    }
    try out.flush();
}
