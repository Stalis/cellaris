//! DSOS Sandboxed WebAssembly Executor (`dsos-exec`).
//!
//! Loads a `.wasm` binary, strictly verifies that it imports ONLY the DSOS
//! Host ABI (rejecting WASI, POSIX, or arbitrary host functions), binds
//! explicitly granted capabilities, and runs `_start`.
//!
//! Usage:
//!   dsos-exec <module.wasm> [--cap ufsi=<uri>] [--in-memory-ramfs] [--fuel <N>]
const std = @import("std");
const Io = std.Io;
const dsos = @import("service_kernel_project");
const wire = dsos.wire;
const ufsi = dsos.ufsi;
const transport = dsos.transport;
const client_rt = dsos.client_rt;
const ramfs = dsos.ramfs;
const exec_host = dsos.exec_host;
const wasm = dsos.wasm;

const LocalRamFsCtx = struct {
    fs: *ramfs.RamFs,
    session: ramfs.SessionState = undefined,

    fn dispatch(ctx_ptr: *anyopaque, opcode: u16, payload: []const u8, out: []u8) wire.DispatchResult {
        const self: *LocalRamFsCtx = @ptrCast(@alignCast(ctx_ptr));
        return self.fs.handle(&self.session, opcode, payload, out);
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
        try out.print("Usage: dsos-exec <module.wasm> [--cap ufsi=<uri>] [--in-memory-ramfs] [--fuel <N>]\n", .{});
        try out.flush();
        return;
    }

    const wasm_path = args[1];
    var ufsi_uris: std.ArrayListUnmanaged([]const u8) = .empty;
    var use_local_ramfs = false;
    var fuel: u64 = 50_000_000;

    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--cap") and i + 1 < args.len) {
            i += 1;
            const spec = args[i];
            if (std.mem.startsWith(u8, spec, "ufsi=")) {
                try ufsi_uris.append(arena, spec["ufsi=".len..]);
            } else {
                try out.print("Unknown capability spec: {s} (expected ufsi=<uri>)\n", .{spec});
                try out.flush();
                return error.InvalidCapabilitySpec;
            }
        } else if (std.mem.eql(u8, args[i], "--in-memory-ramfs")) {
            use_local_ramfs = true;
        } else if (std.mem.eql(u8, args[i], "--fuel") and i + 1 < args.len) {
            i += 1;
            fuel = try std.fmt.parseInt(u64, args[i], 10);
        }
    }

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
        try out.print("[dsos-exec] granted cap={d} -> UFSI v1 ({s})\n", .{ cap_id, uri });
    }

    // Optional in-process RAMFS capability (zero-socket SIP mode)
    var local_fs: ?ramfs.RamFs = null;
    var local_ctx: LocalRamFsCtx = undefined;
    var local_ep: ?exec_host.LocalEndpoint = null;
    defer {
        if (local_ep) |*ep| ep.deinit();
        if (local_fs) |*fs| {
            fs.deinitSession(&local_ctx.session);
            fs.deinit();
        }
    }
    if (use_local_ramfs) {
        local_fs = ramfs.RamFs.init(gpa, io, .{});
        local_ctx = .{ .fs = &local_fs.? };
        local_fs.?.initSession(&local_ctx.session);
        local_ep = try exec_host.LocalEndpoint.init(gpa, &local_ctx, LocalRamFsCtx.dispatch, 32);
        const cap_id = try host_env.grantCapability(.{
            .interface = ufsi.interface_id,
            .interface_version = ufsi.version,
            .target = .{ .local = &local_ep.? },
        });
        try out.print("[dsos-exec] granted cap={d} -> UFSI v1 (in-memory RAMFS)\n", .{cap_id});
    }

    try out.print("[dsos-exec] verifying & executing {s} (fuel={d})...\n", .{ wasm_path, fuel });
    try out.flush();

    const res = wasm.execute(gpa, wasm_bytes, &host_env, .{}, .{ .fuel = fuel }) catch |err| {
        try out.print("[dsos-exec] REJECTED / TRAPPED: {s}\n", .{@errorName(err)});
        try out.flush();
        return err;
    };

    try out.print("[dsos-exec] exit_code={d} instructions={d} fuel_left={d}\n", .{
        res.exit_code, res.instructions_executed, res.fuel_remaining,
    });
    try out.flush();
}
