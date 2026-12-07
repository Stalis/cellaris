//! Layer A — UTI v1 (Unified Threading Interface) operations and codec.
//!
//! Go-inspired goroutine & CSP channel protocol over Cellaris async messaging.
//!
//! Payload encodings (little-endian, canonical, trailing bytes rejected):
//!
//!   SPAWN       req: func_ref u32 | arg u64 | stack_size u32 (0 = default)
//!               ok : goroutine_id u64
//!   YIELD       req: (empty)
//!               ok : (empty)
//!   SLEEP       req: duration_ms u64
//!               ok : (empty)
//!   JOIN        req: goroutine_id u64
//!               ok : exit_value i64
//!   SELF_ID     req: (empty)
//!               ok : goroutine_id u64
//!   CHAN_CREATE req: capacity u32 (0 = unbuffered rendezvous, >0 = buffered)
//!               ok : chan_handle u64
//!   CHAN_SEND   req: chan_handle u64 | len u32 | bytes
//!               ok : (empty)
//!   CHAN_RECV   req: chan_handle u64
//!               ok : closed u8 | len u32 | bytes
//!   CHAN_CLOSE  req: chan_handle u64
//!               ok : (empty)
//!   CHAN_SELECT req: non_blocking u8 | arm_count u8 | [kind u8 | chan_handle u64 | len u32 | bytes]*
//!               ok : selected_arm u8 (0xff = default) | closed u8 | len u32 | bytes
const std = @import("std");
const wire = @import("../core/wire.zig");

pub const interface_id: wire.InterfaceId = .uti;
pub const version: u16 = 1;

pub const max_chan_msg_len: u32 = 16 * 1024;
pub const max_chan_capacity: u32 = 1024;
pub const max_select_arms: u8 = 16;
pub const select_default_arm: u8 = 0xff;
pub const default_stack_size: u32 = 32 * 1024;
pub const max_stack_size: u32 = 256 * 1024;

pub const GoroutineId = u64;
pub const ChanHandle = enum(u64) { invalid = 0, _ };

pub const Opcode = enum(u16) {
    spawn = 1,
    yield = 2,
    sleep = 3,
    join = 4,
    self_id = 5,
    chan_create = 6,
    chan_send = 7,
    chan_recv = 8,
    chan_close = 9,
    chan_select = 10,
};

pub const SelectArmKind = enum(u8) {
    recv = 0,
    send = 1,
};

pub const SelectArm = struct {
    kind: SelectArmKind,
    handle: ChanHandle,
    data: []const u8 = &.{},
};

pub const SelectRequest = struct {
    non_blocking: bool = false,
    arms: []const SelectArm,
};

pub const DecodedSelectRequest = struct {
    non_blocking: bool,
    arm_count: u8,
    arms_buf: [max_select_arms]SelectArm = undefined,

    pub fn arms(self: *const DecodedSelectRequest) []const SelectArm {
        return self.arms_buf[0..self.arm_count];
    }
};

pub const Request = union(Opcode) {
    spawn: struct { func_ref: u32, arg: u64, stack_size: u32 = 0 },
    yield: void,
    sleep: struct { duration_ms: u64 },
    join: struct { gid: GoroutineId },
    self_id: void,
    chan_create: struct { capacity: u32 },
    chan_send: struct { handle: ChanHandle, data: []const u8 },
    chan_recv: struct { handle: ChanHandle },
    chan_close: struct { handle: ChanHandle },
    chan_select: SelectRequest,
};

pub const DecodedRequest = union(Opcode) {
    spawn: struct { func_ref: u32, arg: u64, stack_size: u32 },
    yield: void,
    sleep: struct { duration_ms: u64 },
    join: struct { gid: GoroutineId },
    self_id: void,
    chan_create: struct { capacity: u32 },
    chan_send: struct { handle: ChanHandle, data: []const u8 },
    chan_recv: struct { handle: ChanHandle },
    chan_close: struct { handle: ChanHandle },
    chan_select: DecodedSelectRequest,
};

pub const Result = union(Opcode) {
    spawn: GoroutineId,
    yield: void,
    sleep: void,
    join: i64,
    self_id: GoroutineId,
    chan_create: ChanHandle,
    chan_send: void,
    chan_recv: struct { closed: bool, data: []const u8 },
    chan_close: void,
    chan_select: struct { selected_arm: u8, closed: bool, data: []const u8 },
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

pub fn encodeRequest(req: Request, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    switch (req) {
        .spawn => |r| {
            try e.int(u32, r.func_ref);
            try e.int(u64, r.arg);
            try e.int(u32, r.stack_size);
        },
        .yield => {},
        .sleep => |r| try e.int(u64, r.duration_ms),
        .join => |r| try e.int(u64, r.gid),
        .self_id => {},
        .chan_create => |r| try e.int(u32, r.capacity),
        .chan_send => |r| {
            try e.int(u64, @intFromEnum(r.handle));
            try e.int(u32, @intCast(r.data.len));
            try e.bytes(r.data);
        },
        .chan_recv => |r| try e.int(u64, @intFromEnum(r.handle)),
        .chan_close => |r| try e.int(u64, @intFromEnum(r.handle)),
        .chan_select => |r| {
            try e.int(u8, @intFromBool(r.non_blocking));
            try e.int(u8, @intCast(r.arms.len));
            for (r.arms) |arm| {
                try e.int(u8, @intFromEnum(arm.kind));
                try e.int(u64, @intFromEnum(arm.handle));
                const d = if (arm.kind == .send) arm.data else &[_]u8{};
                try e.int(u32, @intCast(d.len));
                try e.bytes(d);
            }
        },
    }
    return e.written();
}

pub fn decodeRequest(opcode: u16, payload: []const u8) DecodeError!DecodedRequest {
    const op = std.enums.fromInt(Opcode, opcode) orelse return error.UnknownOperation;
    var d: wire.Decoder = .{ .bytes = payload };
    const req: DecodedRequest = switch (op) {
        .spawn => blk: {
            const func_ref = try d.int(u32);
            const arg = try d.int(u64);
            const stack_size = try d.int(u32);
            if (stack_size > max_stack_size) return error.InvalidArgument;
            break :blk .{ .spawn = .{ .func_ref = func_ref, .arg = arg, .stack_size = stack_size } };
        },
        .yield => .yield,
        .sleep => .{ .sleep = .{ .duration_ms = try d.int(u64) } },
        .join => blk: {
            const gid = try d.int(u64);
            if (gid == 0) return error.InvalidArgument;
            break :blk .{ .join = .{ .gid = gid } };
        },
        .self_id => .self_id,
        .chan_create => blk: {
            const cap = try d.int(u32);
            if (cap > max_chan_capacity) return error.InvalidArgument;
            break :blk .{ .chan_create = .{ .capacity = cap } };
        },
        .chan_send => blk: {
            const handle = try decodeHandle(&d);
            const len = try d.int(u32);
            if (len > max_chan_msg_len) return error.InvalidArgument;
            const data = try d.take(len);
            break :blk .{ .chan_send = .{ .handle = handle, .data = data } };
        },
        .chan_recv => .{ .chan_recv = .{ .handle = try decodeHandle(&d) } },
        .chan_close => .{ .chan_close = .{ .handle = try decodeHandle(&d) } },
        .chan_select => blk: {
            const non_blocking = try decodeBool(&d);
            const arm_count = try d.int(u8);
            if (arm_count == 0 or arm_count > max_select_arms) return error.InvalidArgument;
            var sel: DecodedSelectRequest = .{
                .non_blocking = non_blocking,
                .arm_count = arm_count,
            };
            var i: u8 = 0;
            while (i < arm_count) : (i += 1) {
                const kind = std.enums.fromInt(SelectArmKind, try d.int(u8)) orelse return error.InvalidArgument;
                const handle = try decodeHandle(&d);
                const len = try d.int(u32);
                if (len > max_chan_msg_len) return error.InvalidArgument;
                if (kind == .recv and len != 0) return error.InvalidArgument;
                const data = try d.take(len);
                sel.arms_buf[i] = .{ .kind = kind, .handle = handle, .data = data };
            }
            break :blk .{ .chan_select = sel };
        },
    };
    try d.finish();
    return req;
}

pub fn encodeResult(res: Result, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    switch (res) {
        .spawn => |gid| try e.int(u64, gid),
        .yield => {},
        .sleep => {},
        .join => |val| try e.int(i64, val),
        .self_id => |gid| try e.int(u64, gid),
        .chan_create => |h| try e.int(u64, @intFromEnum(h)),
        .chan_send => {},
        .chan_recv => |r| {
            try e.int(u8, @intFromBool(r.closed));
            try e.int(u32, @intCast(r.data.len));
            try e.bytes(r.data);
        },
        .chan_close => {},
        .chan_select => |r| {
            try e.int(u8, r.selected_arm);
            try e.int(u8, @intFromBool(r.closed));
            try e.int(u32, @intCast(r.data.len));
            try e.bytes(r.data);
        },
    }
    return e.written();
}

pub fn decodeResult(op: Opcode, payload: []const u8) DecodeError!Result {
    var d: wire.Decoder = .{ .bytes = payload };
    const res: Result = switch (op) {
        .spawn => .{ .spawn = try d.int(u64) },
        .yield => .yield,
        .sleep => .sleep,
        .join => .{ .join = try d.int(i64) },
        .self_id => .{ .self_id = try d.int(u64) },
        .chan_create => .{ .chan_create = try decodeHandle(&d) },
        .chan_send => .chan_send,
        .chan_recv => blk: {
            const closed = try decodeBool(&d);
            const len = try d.int(u32);
            if (len > max_chan_msg_len) return error.Malformed;
            const data = try d.take(len);
            if (closed and data.len != 0) return error.Malformed;
            break :blk .{ .chan_recv = .{ .closed = closed, .data = data } };
        },
        .chan_close => .chan_close,
        .chan_select => blk: {
            const arm = try d.int(u8);
            const closed = try decodeBool(&d);
            const len = try d.int(u32);
            if (len > max_chan_msg_len) return error.Malformed;
            const data = try d.take(len);
            break :blk .{ .chan_select = .{ .selected_arm = arm, .closed = closed, .data = data } };
        },
    };
    try d.finish();
    return res;
}

fn decodeHandle(d: *wire.Decoder) DecodeError!ChanHandle {
    const h: ChanHandle = @enumFromInt(try d.int(u64));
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
