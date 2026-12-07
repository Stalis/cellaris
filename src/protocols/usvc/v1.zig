//! Layer A — USVC v1 (Unified Service Provider Interface).
//!
//! Granted to user-space WebAssembly services that declare `[[provides]]` ports
//! in their `"cellaris.manifest"`. Allows a Wasm service to receive incoming
//! protocol requests from other Cellaris services bound to its provided port
//! (e.g. `ufsi://my-fs/output`) and return completion payloads or wire error codes.
//!
//! Payload encodings (little-endian, canonical):
//!   RECV     req: (empty)
//!            ok : req_id u64 | opcode u16 | rights u16 | scope_len u8 | scope |
//!                 payload_len u32 | payload
//!   REPLY_OK req: req_id u64 | payload_len u32 | payload
//!            ok : (empty)
//!   REPLY_ERR req: req_id u64 | error_code u16
//!            ok : (empty)
const std = @import("std");
const wire = @import("../core/wire.zig");
const auth = @import("../core/auth.zig");

pub const interface_id: wire.InterfaceId = .usvc;
pub const version: u16 = 1;

pub const Opcode = enum(u16) {
    recv = 1,
    reply_ok = 2,
    reply_err = 3,
};

pub const IncomingRequest = struct {
    req_id: u64,
    opcode: u16,
    rights: auth.Rights,
    scope: []const u8,
    payload: []const u8,
};

pub const Request = union(Opcode) {
    recv: void,
    reply_ok: struct {
        req_id: u64,
        payload: []const u8,
    },
    reply_err: struct {
        req_id: u64,
        code: wire.ErrorCode,
    },
};

pub const Result = union(Opcode) {
    recv: IncomingRequest,
    reply_ok: void,
    reply_err: void,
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
        .recv => {},
        .reply_ok => |r| {
            try e.int(u64, r.req_id);
            try e.int(u32, @intCast(r.payload.len));
            try e.bytes(r.payload);
        },
        .reply_err => |r| {
            try e.int(u64, r.req_id);
            try e.int(u16, @intFromEnum(r.code));
        },
    }
    return e.written();
}

pub fn decodeRequest(opcode: u16, payload: []const u8) DecodeError!Request {
    const op = std.enums.fromInt(Opcode, opcode) orelse return error.UnknownOperation;
    var d: wire.Decoder = .{ .bytes = payload };
    const res: Request = switch (op) {
        .recv => .recv,
        .reply_ok => blk: {
            const req_id = try d.int(u64);
            const plen = try d.int(u32);
            const data = try d.take(plen);
            break :blk .{ .reply_ok = .{ .req_id = req_id, .payload = data } };
        },
        .reply_err => .{ .reply_err = .{
            .req_id = try d.int(u64),
            .code = @enumFromInt(try d.int(u16)),
        } },
    };
    try d.finish();
    return res;
}

pub fn encodeResult(res: Result, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    switch (res) {
        .recv => |r| {
            try e.int(u64, r.req_id);
            try e.int(u16, r.opcode);
            try e.int(u16, r.rights.toInt());
            try e.int(u8, @intCast(r.scope.len));
            try e.bytes(r.scope);
            try e.int(u32, @intCast(r.payload.len));
            try e.bytes(r.payload);
        },
        .reply_ok, .reply_err => {},
    }
    return e.written();
}

pub fn decodeResult(op: Opcode, payload: []const u8) DecodeError!Result {
    var d: wire.Decoder = .{ .bytes = payload };
    const res: Result = switch (op) {
        .recv => blk: {
            const req_id = try d.int(u64);
            const opcode = try d.int(u16);
            const rights = auth.Rights.fromInt(try d.int(u16));
            const slen = try d.int(u8);
            const scope = try d.take(slen);
            const plen = try d.int(u32);
            const data = try d.take(plen);
            break :blk .{ .recv = .{
                .req_id = req_id,
                .opcode = opcode,
                .rights = rights,
                .scope = scope,
                .payload = data,
            } };
        },
        .reply_ok => .reply_ok,
        .reply_err => .reply_err,
    };
    try d.finish();
    return res;
}
