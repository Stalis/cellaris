//! Layer C — transport contract and runtime backend selection.
//!
//! Contract: a backend turns an address into a connected, reliable, ordered
//! byte stream (`std.Io.net.Stream`) or a listener producing such streams.
//! Framing, envelope and lifecycle live above this layer and are identical
//! for every backend. A future kernel-IPC backend adds one `Address` variant.
//!
//! Selection is runtime (`Address` tagged union) because the backend comes
//! from configuration (an endpoint URI); the switch is the only dispatch.
const std = @import("std");
const Io = std.Io;
const net = Io.net;
const wire = @import("../protocols/core/wire.zig");
pub const local = @import("local/local.zig");
pub const tcp = @import("tcp/tcp.zig");

pub const Address = union(enum) {
    unix: []const u8,
    tcp: net.IpAddress,

    pub fn backendName(a: Address) []const u8 {
        return switch (a) {
            .unix => local.name,
            .tcp => tcp.name,
        };
    }

    pub fn connect(a: Address, io: Io) !net.Stream {
        return switch (a) {
            .unix => |p| local.connect(io, p),
            .tcp => |ip| tcp.connect(io, ip),
        };
    }

    pub fn listen(a: Address, io: Io) !net.Server {
        return switch (a) {
            .unix => |p| local.listen(io, p),
            .tcp => |ip| tcp.listen(io, ip),
        };
    }

    pub fn format(a: Address, w: *Io.Writer) Io.Writer.Error!void {
        switch (a) {
            .unix => |p| try w.print("unix:{s}", .{p}),
            .tcp => |ip| try w.print("tcp:{f}", .{ip}),
        }
    }
};

/// Explicitly configured service endpoint: transport address + logical id.
pub const Endpoint = struct {
    address: Address,
    id: wire.EndpointId,

    pub const ParseError = error{InvalidEndpoint};

    /// URI forms (the `#id` suffix is optional, decimal or 0x-hex):
    ///   unix:/tmp/cellaris-ramfs.sock#16
    ///   tcp:127.0.0.1:7070#0x10
    /// The returned value borrows `uri`.
    pub fn parse(uri: []const u8, default_id: wire.EndpointId) ParseError!Endpoint {
        var rest = uri;
        var id = default_id;
        if (std.mem.findScalarLast(u8, rest, '#')) |i| {
            id = std.fmt.parseInt(u64, rest[i + 1 ..], 0) catch return error.InvalidEndpoint;
            rest = rest[0..i];
        }
        if (id == 0) return error.InvalidEndpoint;
        if (std.mem.startsWith(u8, rest, "unix:")) {
            const path = rest["unix:".len..];
            if (path.len == 0 or path.len > net.UnixAddress.max_len) return error.InvalidEndpoint;
            return .{ .address = .{ .unix = path }, .id = id };
        }
        if (std.mem.startsWith(u8, rest, "tcp:")) {
            const ip = net.IpAddress.parseLiteral(rest["tcp:".len..]) catch return error.InvalidEndpoint;
            return .{ .address = .{ .tcp = ip }, .id = id };
        }
        return error.InvalidEndpoint;
    }
};
