//! UCI v1 Key-Value Configuration service daemon (`config-server`).
//!
//! Usage:
//!   config-server [--listen <uri>] [--auth-secret <secret>] [--workers <N>] [--seed <k>=<v>]
//!
//! Default listen: unix:/tmp/cellaris-config.sock#2
//! Prints `READY <bound-uri>#<id>` to stdout once listening.
const std = @import("std");
const Io = std.Io;
const cellaris = @import("cellaris");
const auth = cellaris.auth;
const kvconfig = cellaris.kvconfig;
const server_rt = cellaris.server_rt;
const transport = cellaris.transport;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;

    const args = try init.minimal.args.toSlice(arena);

    var listen_uri: []const u8 = "unix:/tmp/cellaris-config.sock#2";
    var secret: []const u8 = "cellaris-dev-secret";
    var workers: u16 = 4;
    var seeds: std.ArrayListUnmanaged([]const u8) = .empty;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--listen") and i + 1 < args.len) {
            i += 1;
            listen_uri = args[i];
        } else if (std.mem.eql(u8, args[i], "--auth-secret") and i + 1 < args.len) {
            i += 1;
            secret = args[i];
        } else if (std.mem.eql(u8, args[i], "--workers") and i + 1 < args.len) {
            i += 1;
            workers = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--seed") and i + 1 < args.len) {
            i += 1;
            try seeds.append(arena, args[i]);
        }
    }

    const ep = try transport.Endpoint.parse(listen_uri, 2);
    const auth_key = auth.deriveKey(secret);

    var store = kvconfig.KvConfig.init(gpa, io, .{});
    defer store.deinit();

    for (seeds.items) |kv_str| {
        if (std.mem.indexOfScalar(u8, kv_str, '=')) |eq| {
            try store.seed(kv_str[0..eq], kv_str[eq + 1 ..]);
        }
    }

    const ServerType = server_rt.Server(kvconfig.KvConfig);
    const srv = try ServerType.init(gpa, io, &store, ep, .{
        .workers = workers,
        .queue_capacity = 128,
        .auth_key = auth_key,
        .require_auth = true,
    });
    defer srv.deinit();

    try srv.start();

    var stdout_buf: [256]u8 = undefined;
    var stdout_w = Io.File.stdout().writer(io, &stdout_buf);
    try stdout_w.interface.print("READY {f}#{d}\n", .{ srv.boundAddress(), ep.id });
    try stdout_w.interface.flush();

    while (true) {
        Io.sleep(io, Io.Duration.fromSeconds(3600), .awake) catch break;
    }
    srv.stop();
}
