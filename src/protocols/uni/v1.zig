//! Layer A — UNI v1 (Unified Networking Interface) operations and codec.
//!
//! Transport-agnostic TCP listener & stream protocol for Cellaris guests.
//!
//! Payload encodings (little-endian, canonical, trailing bytes rejected):
//!
//!   LISTEN req: host_len u16 | host | port u16 (0 = OS ephemeral port)
//!          ok : listener_handle u64 | bound_port u16
//!   ACCEPT req: listener_handle u64
//!          ok : conn_handle u64 | peer_len u16 | peer_addr
//!   RECV   req: conn_handle u64 | max_len u32 (<= max_io_len)
//!          ok : eof u8 | data_len u32 | data
//!   SEND   req: conn_handle u64 | data_len u32 | data
//!          ok : bytes_sent u32
//!   CLOSE  req: handle u64
//!          ok : (empty)
const std = @import("std");
const wire = @import("../core/wire.zig");

pub const interface_id: wire.InterfaceId = .uni;
pub const version: u16 = 1;

pub const max_addr_len = 128;
pub const max_io_len: u32 = 32 * 1024;

pub const NetHandle = enum(u64) { invalid = 0, _ };

pub const Opcode = enum(u16) {
    listen = 1,
    accept = 2,
    recv = 3,
    send = 4,
    close = 5,
};

pub const Request = union(Opcode) {
    listen: struct { host: []const u8, port: u16 },
    accept: struct { listener: NetHandle },
    recv: struct { conn: NetHandle, max_len: u32 },
    send: struct { conn: NetHandle, data: []const u8 },
    close: struct { handle: NetHandle },
};

pub const Result = union(Opcode) {
    listen: struct { listener: NetHandle, bound_port: u16 },
    accept: struct { conn: NetHandle, peer: []const u8 },
    recv: struct { eof: bool, data: []const u8 },
    send: u32,
    close: void,
};

pub const DecodeError = error{
    UnknownOperation,
    Malformed,
    InvalidHandle,
    InvalidArgument,
};

pub fn errorCode(err: DecodeError) wire.ErrorCode {
    return switch (err) {
        error.UnknownOperation => .unknown_operation,
        error.Malformed => .malformed_message,
        error.InvalidHandle => .invalid_handle,
        error.InvalidArgument => .invalid_argument,
    };
}

pub fn validHost(host: []const u8) bool {
    if (host.len == 0 or host.len > max_addr_len) return false;
    for (host) |ch| {
        const ok = (ch >= '0' and ch <= '9') or
            (ch >= 'a' and ch <= 'f') or
            (ch >= 'A' and ch <= 'F') or
            ch == '.' or ch == ':';
        if (!ok) return false;
    }
    return true;
}

pub fn encodeRequest(req: Request, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    switch (req) {
        .listen => |r| {
            try e.int(u16, @intCast(r.host.len));
            try e.bytes(r.host);
            try e.int(u16, r.port);
        },
        .accept => |r| try e.int(u64, @intFromEnum(r.listener)),
        .recv => |r| {
            try e.int(u64, @intFromEnum(r.conn));
            try e.int(u32, r.max_len);
        },
        .send => |r| {
            try e.int(u64, @intFromEnum(r.conn));
            try e.int(u32, @intCast(r.data.len));
            try e.bytes(r.data);
        },
        .close => |r| try e.int(u64, @intFromEnum(r.handle)),
    }
    return e.written();
}

pub fn decodeRequest(opcode: u16, payload: []const u8) DecodeError!Request {
    const op = std.enums.fromInt(Opcode, opcode) orelse return error.UnknownOperation;
    var d: wire.Decoder = .{ .bytes = payload };
    const req: Request = switch (op) {
        .listen => blk: {
            const hlen = try d.int(u16);
            const host = try d.take(hlen);
            if (!validHost(host)) return error.InvalidArgument;
            const port = try d.int(u16);
            break :blk .{ .listen = .{ .host = host, .port = port } };
        },
        .accept => .{ .accept = .{ .listener = try decodeHandle(&d) } },
        .recv => blk: {
            const conn = try decodeHandle(&d);
            const max_len = try d.int(u32);
            if (max_len == 0 or max_len > max_io_len) return error.InvalidArgument;
            break :blk .{ .recv = .{ .conn = conn, .max_len = max_len } };
        },
        .send => blk: {
            const conn = try decodeHandle(&d);
            const len = try d.int(u32);
            if (len > max_io_len) return error.InvalidArgument;
            const data = try d.take(len);
            break :blk .{ .send = .{ .conn = conn, .data = data } };
        },
        .close => .{ .close = .{ .handle = try decodeHandle(&d) } },
    };
    try d.finish();
    return req;
}

pub fn encodeResult(res: Result, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    switch (res) {
        .listen => |r| {
            try e.int(u64, @intFromEnum(r.listener));
            try e.int(u16, r.bound_port);
        },
        .accept => |r| {
            try e.int(u64, @intFromEnum(r.conn));
            try e.int(u16, @intCast(r.peer.len));
            try e.bytes(r.peer);
        },
        .recv => |r| {
            try e.int(u8, @intFromBool(r.eof));
            try e.int(u32, @intCast(r.data.len));
            try e.bytes(r.data);
        },
        .send => |n| try e.int(u32, n),
        .close => {},
    }
    return e.written();
}

pub fn decodeResult(op: Opcode, payload: []const u8) DecodeError!Result {
    var d: wire.Decoder = .{ .bytes = payload };
    const res: Result = switch (op) {
        .listen => blk: {
            const h = try decodeHandle(&d);
            const port = try d.int(u16);
            break :blk .{ .listen = .{ .listener = h, .bound_port = port } };
        },
        .accept => blk: {
            const h = try decodeHandle(&d);
            const plen = try d.int(u16);
            if (plen > max_addr_len) return error.Malformed;
            const peer = try d.take(plen);
            break :blk .{ .accept = .{ .conn = h, .peer = peer } };
        },
        .recv => blk: {
            const eof = try decodeBool(&d);
            const len = try d.int(u32);
            if (len > max_io_len) return error.Malformed;
            const data = try d.take(len);
            break :blk .{ .recv = .{ .eof = eof, .data = data } };
        },
        .send => .{ .send = try d.int(u32) },
        .close => .close,
    };
    try d.finish();
    return res;
}

fn decodeHandle(d: *wire.Decoder) DecodeError!NetHandle {
    const h: NetHandle = @enumFromInt(try d.int(u64));
    if (h == .invalid) return error.InvalidHandle;
    return h;
}

fn decodeBool(d: *wire.Decoder) DecodeError!bool {
    return switch (try d.int(u8)) {
        0 => false,
        1 => true,
        else => error.Malformed,
    };
}
