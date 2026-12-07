//! RAMFS service daemon entry point.
//!
//! Usage:
//!   ramfs-server [--listen <uri>] [--workers <N>] [--inject-delay-ms <ms>]
//!
//! Default listen: unix:/tmp/cellaris-ramfs.sock#1
//! Prints `READY <bound-uri>` to stdout once listening.
const std = @import("std");
const Io = std.Io;
const cellaris = @import("cellaris");
const ramfs = cellaris.ramfs;
const server_rt = cellaris.server_rt;
const transport = cellaris.transport;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;

    const args = try init.minimal.args.toSlice(arena);

    var listen_uri: []const u8 = "unix:/tmp/cellaris-ramfs.sock#1";
    var workers: u16 = 4;
    var delay_ms: u64 = 0;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--listen") and i + 1 < args.len) {
            i += 1;
            listen_uri = args[i];
        } else if (std.mem.eql(u8, args[i], "--workers") and i + 1 < args.len) {
            i += 1;
            workers = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--inject-delay-ms") and i + 1 < args.len) {
            i += 1;
            delay_ms = try std.fmt.parseInt(u64, args[i], 10);
        }
    }

    const ep = try transport.Endpoint.parse(listen_uri, 1);

    var fs = ramfs.RamFs.init(gpa, io, .{});
    defer fs.deinit();

    const ServerType = server_rt.Server(ramfs.RamFs);
    const srv = try ServerType.init(gpa, io, &fs, ep, .{
        .workers = workers,
        .queue_capacity = 128,
        .injected_delay = Io.Duration.fromMilliseconds(@intCast(delay_ms)),
    });
    defer srv.deinit();

    try srv.start();

    // Print readiness line for test harnesses and supervisors.
    var stdout_buf: [256]u8 = undefined;
    var stdout_w = Io.File.stdout().writer(io, &stdout_buf);
    try stdout_w.interface.print("READY {f}#{d}\n", .{ srv.boundAddress(), ep.id });
    try stdout_w.interface.flush();

    // Run until SIGINT / SIGTERM or parent close. For MVP, sleep forever;
    // tests and supervisor stop it by sending SIGTERM or killing the process.
    while (true) {
        Io.sleep(io, Io.Duration.fromSeconds(3600), .awake) catch break;
    }
    srv.stop();
}
