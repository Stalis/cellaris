//! Layer C — remote transport: TCP. Carries the identical framed wire
//! protocol; nothing in the protocol depends on TCP.
const std = @import("std");
const Io = std.Io;
const net = Io.net;
const posix = std.posix;

pub const name = "tcp";

pub fn connect(io: Io, addr: net.IpAddress) !net.Stream {
    const stream = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    setNoDelay(stream);
    return stream;
}

pub fn listen(io: Io, addr: net.IpAddress) !net.Server {
    return addr.listen(io, .{ .reuse_address = true });
}

/// Frames are flushed individually; disable Nagle so small requests and
/// ACCEPTED messages are not delayed. Best effort.
pub fn setNoDelay(stream: net.Stream) void {
    const one: c_int = 1;
    posix.setsockopt(stream.socket.handle, posix.IPPROTO.TCP, posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
}
