//! Layer A — UConI v1 (Unified Console Interface) operations and codec.
//!
//! Turns terminal input/output into an explicit Cellaris capability so only
//! authorized services (such as `cellsh.wasm`) can read user commands or write
//! to the interactive console.
//!
//! Payload encodings (little-endian, canonical, trailing bytes rejected):
//!
//!   WRITE     req: len u32 | bytes (<= max_io_len)
//!             ok : written u32
//!   READ_LINE req: max_len u32 (<= max_io_len)
//!             ok : eof u8 | len u32 | line_bytes (trailing CR/LF stripped)
const std = @import("std");
const wire = @import("../core/wire.zig");

pub const interface_id: wire.InterfaceId = .uconi;
pub const version: u16 = 1;

pub const max_io_len: u32 = 8 * 1024;

pub const Opcode = enum(u16) {
    write = 1,
    read_line = 2,
};

pub const Request = union(Opcode) {
    write: struct { data: []const u8 },
    read_line: struct { max_len: u32 },
};

pub const Result = union(Opcode) {
    write: u32,
    read_line: struct { eof: bool, line: []const u8 },
};

pub const DecodeError = error{
    UnknownOperation,
    Malformed,
    InvalidArgument,
};

pub fn errorCode(err: DecodeError) wire.ErrorCode {
    return switch (err) {
        error.UnknownOperation => .unknown_operation,
        error.Malformed => .malformed_message,
        error.InvalidArgument => .invalid_argument,
    };
}

pub fn encodeRequest(req: Request, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    switch (req) {
        .write => |r| {
            try e.int(u32, @intCast(r.data.len));
            try e.bytes(r.data);
        },
        .read_line => |r| try e.int(u32, r.max_len),
    }
    return e.written();
}

pub fn decodeRequest(opcode: u16, payload: []const u8) DecodeError!Request {
    const op = std.enums.fromInt(Opcode, opcode) orelse return error.UnknownOperation;
    var d: wire.Decoder = .{ .bytes = payload };
    const req: Request = switch (op) {
        .write => blk: {
            const len = try d.int(u32);
            if (len > max_io_len) return error.InvalidArgument;
            const data = try d.take(len);
            break :blk .{ .write = .{ .data = data } };
        },
        .read_line => blk: {
            const max_len = try d.int(u32);
            if (max_len == 0 or max_len > max_io_len) return error.InvalidArgument;
            break :blk .{ .read_line = .{ .max_len = max_len } };
        },
    };
    try d.finish();
    return req;
}

pub fn encodeResult(res: Result, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    switch (res) {
        .write => |n| try e.int(u32, n),
        .read_line => |r| {
            try e.int(u8, @intFromBool(r.eof));
            try e.int(u32, @intCast(r.line.len));
            try e.bytes(r.line);
        },
    }
    return e.written();
}

pub fn decodeResult(op: Opcode, payload: []const u8) DecodeError!Result {
    var d: wire.Decoder = .{ .bytes = payload };
    const res: Result = switch (op) {
        .write => .{ .write = try d.int(u32) },
        .read_line => blk: {
            const eof = switch (try d.int(u8)) {
                0 => false,
                1 => true,
                else => return error.Malformed,
            };
            const len = try d.int(u32);
            if (len > max_io_len) return error.Malformed;
            const line = try d.take(len);
            break :blk .{ .read_line = .{ .eof = eof, .line = line } };
        },
    };
    try d.finish();
    return res;
}
