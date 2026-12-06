//! Layer A — UCI v1 (Unified Configuration Interface) operations and codec.
//!
//! Key-value configuration service protocol with scope-based authorization.
//!
//! Payload encodings (little-endian, canonical, trailing bytes rejected):
//!
//!   GET    req: key_len u16 | key
//!          ok : exists u8 | val_len u32 | value
//!   SET    req: key_len u16 | key | val_len u32 | value
//!          ok : (empty)
//!   DELETE req: key_len u16 | key
//!          ok : existed u8
//!   LIST   req: prefix_len u16 | prefix
//!          ok : count u16 | [key_len u16 | key]...
//!   WHOAMI req: (empty)
//!          ok : rights u16 | subject_len u8 | subject | scope_len u8 | scope
const std = @import("std");
const wire = @import("../core/wire.zig");
const auth = @import("../core/auth.zig");

pub const interface_id: wire.InterfaceId = .uci;
pub const version: u16 = 1;

pub const max_key_len = 128;
pub const max_value_len: u32 = 16 * 1024;
pub const max_list_keys: u16 = 256;

pub const Opcode = enum(u16) {
    get = 1,
    set = 2,
    delete = 3,
    list = 4,
    whoami = 5,
};

pub const WhoAmI = struct {
    rights: auth.Rights,
    subject: []const u8,
    scope: []const u8,
};

/// Zero-allocation iterator over encoded key list returned by `LIST`.
pub const KeyList = struct {
    count: u16,
    raw_entries: []const u8,

    pub const Iterator = struct {
        d: wire.Decoder,
        remaining: u16,

        pub fn next(self: *Iterator) ?[]const u8 {
            if (self.remaining == 0) return null;
            const len = self.d.int(u16) catch return null;
            const key = self.d.take(len) catch return null;
            self.remaining -= 1;
            return key;
        }
    };

    pub fn iterator(self: KeyList) Iterator {
        return .{ .d = .{ .bytes = self.raw_entries }, .remaining = self.count };
    }
};

pub const Request = union(Opcode) {
    get: struct { key: []const u8 },
    set: struct { key: []const u8, value: []const u8 },
    delete: struct { key: []const u8 },
    list: struct { prefix: []const u8 },
    whoami: void,
};

pub const Result = union(Opcode) {
    get: struct { exists: bool, value: []const u8 },
    set: void,
    delete: struct { existed: bool },
    list: KeyList,
    whoami: WhoAmI,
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

pub fn validKey(key: []const u8) bool {
    if (key.len == 0 or key.len > max_key_len) return false;
    if (key[0] == '.' or key[key.len - 1] == '.') return false;
    var prev_dot = false;
    for (key) |ch| {
        if (ch == '.') {
            if (prev_dot) return false;
            prev_dot = true;
            continue;
        }
        prev_dot = false;
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '_' or ch == '-';
        if (!ok) return false;
    }
    return true;
}

pub fn validPrefix(prefix: []const u8) bool {
    if (prefix.len == 0) return true;
    if (prefix.len > max_key_len) return false;
    if (prefix[0] == '.') return false;
    var prev_dot = false;
    for (prefix) |ch| {
        if (ch == '.') {
            if (prev_dot) return false;
            prev_dot = true;
            continue;
        }
        prev_dot = false;
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '_' or ch == '-';
        if (!ok) return false;
    }
    return true;
}

pub fn encodeRequest(req: Request, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    switch (req) {
        .get => |r| try encodeShortBytes(&e, r.key),
        .set => |r| {
            try encodeShortBytes(&e, r.key);
            try e.int(u32, @intCast(r.value.len));
            try e.bytes(r.value);
        },
        .delete => |r| try encodeShortBytes(&e, r.key),
        .list => |r| try encodeShortBytes(&e, r.prefix),
        .whoami => {},
    }
    return e.written();
}

pub fn decodeRequest(opcode: u16, payload: []const u8) DecodeError!Request {
    const op = std.enums.fromInt(Opcode, opcode) orelse return error.UnknownOperation;
    var d: wire.Decoder = .{ .bytes = payload };
    const req: Request = switch (op) {
        .get => .{ .get = .{ .key = try decodeKey(&d) } },
        .set => blk: {
            const key = try decodeKey(&d);
            const val_len = try d.int(u32);
            if (val_len > max_value_len) return error.InvalidArgument;
            const val = try d.take(val_len);
            break :blk .{ .set = .{ .key = key, .value = val } };
        },
        .delete => .{ .delete = .{ .key = try decodeKey(&d) } },
        .list => blk: {
            const len = try d.int(u16);
            const prefix = try d.take(len);
            if (!validPrefix(prefix)) return error.InvalidArgument;
            break :blk .{ .list = .{ .prefix = prefix } };
        },
        .whoami => .whoami,
    };
    try d.finish();
    return req;
}

pub fn encodeResult(res: Result, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    switch (res) {
        .get => |r| {
            try e.int(u8, @intFromBool(r.exists));
            try e.int(u32, @intCast(r.value.len));
            try e.bytes(r.value);
        },
        .set => {},
        .delete => |r| try e.int(u8, @intFromBool(r.existed)),
        .list => |l| {
            try e.int(u16, l.count);
            try e.bytes(l.raw_entries);
        },
        .whoami => |w| {
            try e.int(u16, @bitCast(w.rights));
            try e.int(u8, @intCast(w.subject.len));
            try e.bytes(w.subject);
            try e.int(u8, @intCast(w.scope.len));
            try e.bytes(w.scope);
        },
    }
    return e.written();
}

/// Encodes a slice of keys directly into a `LIST` completion payload.
pub fn encodeListResult(keys: []const []const u8, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    try e.int(u16, @intCast(keys.len));
    for (keys) |k| {
        try encodeShortBytes(&e, k);
    }
    return e.written();
}

pub fn decodeResult(op: Opcode, payload: []const u8) DecodeError!Result {
    var d: wire.Decoder = .{ .bytes = payload };
    const res: Result = switch (op) {
        .get => blk: {
            const exists = try decodeBool(&d);
            const val_len = try d.int(u32);
            if (val_len > max_value_len) return error.Malformed;
            const val = try d.take(val_len);
            if (!exists and val.len != 0) return error.Malformed;
            break :blk .{ .get = .{ .exists = exists, .value = val } };
        },
        .set => .set,
        .delete => .{ .delete = .{ .existed = try decodeBool(&d) } },
        .list => blk: {
            const count = try d.int(u16);
            const start_pos = d.pos;
            var i: u16 = 0;
            while (i < count) : (i += 1) {
                const klen = try d.int(u16);
                const k = try d.take(klen);
                if (!validKey(k)) return error.Malformed;
            }
            const raw_entries = d.bytes[start_pos..d.pos];
            break :blk .{ .list = .{ .count = count, .raw_entries = raw_entries } };
        },
        .whoami => blk: {
            const rights: auth.Rights = @bitCast(try d.int(u16));
            if (rights.reserved != 0) return error.Malformed;
            const sub_len = try d.int(u8);
            const sub = try d.take(sub_len);
            const sc_len = try d.int(u8);
            const sc = try d.take(sc_len);
            break :blk .{ .whoami = .{ .rights = rights, .subject = sub, .scope = sc } };
        },
    };
    try d.finish();
    return res;
}

pub const ImplError = error{
    Unauthenticated,
    PermissionDenied,
    ResourceExhausted,
    InvalidArgument,
};

pub fn implErrorCode(err: ImplError) wire.ErrorCode {
    return switch (err) {
        error.Unauthenticated => .unauthenticated,
        error.PermissionDenied => .permission_denied,
        error.ResourceExhausted => .resource_exhausted,
        error.InvalidArgument => .invalid_argument,
    };
}

/// Glue between the generic service runtime and a UCI implementation.
pub fn dispatch(
    impl: anytype,
    session: anytype,
    opcode: u16,
    payload: []const u8,
    out: []u8,
) wire.DispatchResult {
    const req = decodeRequest(opcode, payload) catch |err| return .{ .failure = errorCode(err) };
    switch (req) {
        .get => |r| {
            var val_buf: [max_value_len]u8 = undefined;
            const gr = impl.get(session, r.key, &val_buf) catch |err| return .{ .failure = implErrorCode(err) };
            const bytes = encodeResult(.{ .get = .{ .exists = gr.exists, .value = val_buf[0..gr.len] } }, out) catch
                return .{ .failure = .internal_error };
            return .{ .completion = bytes };
        },
        .set => |r| {
            impl.set(session, r.key, r.value) catch |err| return .{ .failure = implErrorCode(err) };
            const bytes = encodeResult(.set, out) catch return .{ .failure = .internal_error };
            return .{ .completion = bytes };
        },
        .delete => |r| {
            const existed = impl.delete(session, r.key) catch |err| return .{ .failure = implErrorCode(err) };
            const bytes = encodeResult(.{ .delete = .{ .existed = existed } }, out) catch
                return .{ .failure = .internal_error };
            return .{ .completion = bytes };
        },
        .list => |r| {
            const bytes = impl.listEncoded(session, r.prefix, out) catch |err| return .{ .failure = implErrorCode(err) };
            return .{ .completion = bytes };
        },
        .whoami => {
            const p: auth.Principal = impl.whoami(session) catch |err| return .{ .failure = implErrorCode(err) };
            const bytes = encodeResult(.{ .whoami = .{
                .rights = p.rights,
                .subject = p.subject(),
                .scope = p.scope(),
            } }, out) catch return .{ .failure = .internal_error };
            return .{ .completion = bytes };
        },
    }
}

fn encodeShortBytes(e: *wire.Encoder, s: []const u8) wire.Encoder.Error!void {
    try e.int(u16, @intCast(s.len));
    try e.bytes(s);
}

fn decodeKey(d: *wire.Decoder) DecodeError![]const u8 {
    const len = try d.int(u16);
    const key = try d.take(len);
    if (!validKey(key)) return error.InvalidArgument;
    return key;
}

fn decodeBool(d: *wire.Decoder) DecodeError!bool {
    return switch (try d.int(u8)) {
        0 => false,
        1 => true,
        else => error.Malformed,
    };
}
