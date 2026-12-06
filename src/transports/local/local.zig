//! Layer C — local transport: Unix domain sockets (no network loopback).
const std = @import("std");
const Io = std.Io;
const net = Io.net;

pub const name = "unix";

pub fn connect(io: Io, path: []const u8) !net.Stream {
    const addr = try net.UnixAddress.init(path);
    return addr.connect(io);
}

/// Removes a stale socket file before binding; the caller removes it again
/// via `unlink` on shutdown.
pub fn listen(io: Io, path: []const u8) !net.Server {
    const addr = try net.UnixAddress.init(path);
    unlink(io, path);
    return addr.listen(io, .{});
}

pub fn unlink(io: Io, path: []const u8) void {
    Io.Dir.cwd().deleteFile(io, path) catch {};
}
