//! Layer A — UFSI v1 (Unified FileSystem Interface) operations and codec.
//!
//! Payload encodings (little-endian, canonical, trailing bytes rejected):
//!
//!   OPEN  req: mode u8 | flags u8 | path_len u16 | path
//!         ok : handle u64
//!   READ  req: handle u64 | offset u64 | length u32 (<= max_io_len)
//!         ok : eof u8 | data_ref
//!   WRITE req: handle u64 | offset u64 | data_ref
//!         ok : written u32
//!   CLOSE  req: handle u64
//!          ok : (empty)
//!   STAT   req: path_len u16 | path
//!          ok : exists u8 | kind u8 | size u64
//!   LIST   req: prefix_len u16 | prefix (empty or "/" lists all)
//!          ok : count u16 | [kind u8 | size u64 | path_len u16 | path]*
//!   REMOVE req: path_len u16 | path
//!          ok : (empty)
//!   RENAME req: old_path_len u16 | old_path | new_path_len u16 | new_path
//!          ok : (empty)
//!
//!   data_ref: kind u8 | len u32 | bytes   (only kind=inline_bytes in v1)
const std = @import("std");
const wire = @import("../core/wire.zig");

pub const interface_id: wire.InterfaceId = .ufsi;
pub const version: u16 = 1;

pub const max_path_len = 255;
/// Largest READ/WRITE chunk carried inline in one message.
pub const max_io_len: u32 = 32 * 1024;
pub const max_list_entries: u16 = 256;

pub const Opcode = enum(u16) {
    open = 1,
    read = 2,
    write = 3,
    close = 4,
    stat = 5,
    list = 6,
    remove = 7,
    rename = 8,
};

pub const AccessMode = enum(u8) {
    read = 1,
    write = 2,
    read_write = 3,

    pub fn canRead(m: AccessMode) bool {
        return m != .write;
    }
    pub fn canWrite(m: AccessMode) bool {
        return m != .read;
    }
};

pub const OpenFlags = packed struct(u8) {
    /// Create the file if it does not exist (requires a writable mode).
    create: bool = false,
    /// Truncate to zero length on open (requires a writable mode).
    truncate: bool = false,
    reserved: u6 = 0,
};

/// Opaque per-session file descriptor issued by a provider. Value 0 is never
/// valid. Encodes nothing a client may interpret; only the issuing session
/// of the issuing provider can resolve it.
pub const FileHandle = enum(u64) { invalid = 0, _ };

pub const FileKind = enum(u8) { none = 0, regular = 1 };

/// Data reference model. v1 implements `inline_bytes` only; other kinds are
/// reserved so future versions can carry shared-memory, kernel memory object,
/// or remote stream references without changing the envelope.
pub const DataRefKind = enum(u8) {
    inline_bytes = 0,
    shared_memory = 1,
    kernel_memory_object = 2,
    remote_stream = 3,
    _,
};

pub const Stat = struct {
    exists: bool,
    kind: FileKind,
    size: u64,
};

pub const DirEntry = struct {
    kind: FileKind,
    size: u64,
    path: []const u8,
};

/// Zero-allocation iterator over encoded directory entries returned by `LIST`.
pub const DirList = struct {
    count: u16,
    raw_entries: []const u8,

    pub const Iterator = struct {
        d: wire.Decoder,
        remaining: u16,

        pub fn next(self: *Iterator) ?DirEntry {
            if (self.remaining == 0) return null;
            const entry = decodeDirEntry(&self.d) catch return null;
            self.remaining -= 1;
            return entry;
        }
    };

    pub fn iterator(self: DirList) Iterator {
        return .{ .d = .{ .bytes = self.raw_entries }, .remaining = self.count };
    }
};

pub const Request = union(Opcode) {
    open: struct { path: []const u8, mode: AccessMode, flags: OpenFlags = .{} },
    read: struct { handle: FileHandle, offset: u64, length: u32 },
    write: struct { handle: FileHandle, offset: u64, data: []const u8 },
    close: struct { handle: FileHandle },
    stat: struct { path: []const u8 },
    list: struct { prefix: []const u8 = "" },
    remove: struct { path: []const u8 },
    rename: struct { old_path: []const u8, new_path: []const u8 },
};

pub const Result = union(Opcode) {
    open: FileHandle,
    read: struct { data: []const u8, eof: bool },
    write: u32,
    close: void,
    stat: Stat,
    list: DirList,
    remove: void,
    rename: void,
};

/// Errors a decoder can report; each maps 1:1 onto a wire `ErrorCode`.
pub const DecodeError = error{
    UnknownOperation,
    Malformed,
    InvalidHandle,
    InvalidArgument,
    UnsupportedOperation,
};

pub fn errorCode(err: DecodeError) wire.ErrorCode {
    return switch (err) {
        error.UnknownOperation => .unknown_operation,
        error.Malformed => .malformed_message,
        error.InvalidHandle => .invalid_handle,
        error.InvalidArgument => .invalid_argument,
        error.UnsupportedOperation => .unsupported_operation,
    };
}

pub fn isKnownOpcode(opcode: u16) bool {
    return std.enums.fromInt(Opcode, opcode) != null;
}

pub fn encodeRequest(req: Request, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    switch (req) {
        .open => |r| {
            try e.int(u8, @intFromEnum(r.mode));
            try e.int(u8, @bitCast(r.flags));
            try encodePath(&e, r.path);
        },
        .read => |r| {
            try e.int(u64, @intFromEnum(r.handle));
            try e.int(u64, r.offset);
            try e.int(u32, r.length);
        },
        .write => |r| {
            try e.int(u64, @intFromEnum(r.handle));
            try e.int(u64, r.offset);
            try encodeInline(&e, r.data);
        },
        .close => |r| try e.int(u64, @intFromEnum(r.handle)),
        .stat => |r| try encodePath(&e, r.path),
        .list => |r| try encodePath(&e, r.prefix),
        .remove => |r| try encodePath(&e, r.path),
        .rename => |r| {
            try encodePath(&e, r.old_path);
            try encodePath(&e, r.new_path);
        },
    }
    return e.written();
}

/// Decodes and validates an untrusted request. Returned slices borrow `payload`.
pub fn decodeRequest(opcode: u16, payload: []const u8) DecodeError!Request {
    const op = std.enums.fromInt(Opcode, opcode) orelse return error.UnknownOperation;
    var d: wire.Decoder = .{ .bytes = payload };
    const req: Request = switch (op) {
        .open => blk: {
            const mode = std.enums.fromInt(AccessMode, try d.int(u8)) orelse return error.InvalidArgument;
            const flags: OpenFlags = @bitCast(try d.int(u8));
            if (flags.reserved != 0) return error.InvalidArgument;
            if ((flags.create or flags.truncate) and !mode.canWrite()) return error.InvalidArgument;
            break :blk .{ .open = .{ .mode = mode, .flags = flags, .path = try decodePath(&d) } };
        },
        .read => blk: {
            const handle = try decodeHandle(&d);
            const offset = try d.int(u64);
            const length = try d.int(u32);
            if (length > max_io_len) return error.InvalidArgument;
            break :blk .{ .read = .{ .handle = handle, .offset = offset, .length = length } };
        },
        .write => blk: {
            const handle = try decodeHandle(&d);
            const offset = try d.int(u64);
            break :blk .{ .write = .{ .handle = handle, .offset = offset, .data = try decodeInline(&d) } };
        },
        .close => .{ .close = .{ .handle = try decodeHandle(&d) } },
        .stat => .{ .stat = .{ .path = try decodePath(&d) } },
        .list => blk: {
            const len = try d.int(u16);
            const prefix = try d.take(len);
            if (!validPrefix(prefix)) return error.InvalidArgument;
            break :blk .{ .list = .{ .prefix = prefix } };
        },
        .remove => .{ .remove = .{ .path = try decodePath(&d) } },
        .rename => blk: {
            const old_path = try decodePath(&d);
            const new_path = try decodePath(&d);
            break :blk .{ .rename = .{ .old_path = old_path, .new_path = new_path } };
        },
    };
    try d.finish();
    return req;
}

pub fn encodeDirEntry(e: *wire.Encoder, entry: DirEntry) wire.Encoder.Error!void {
    try e.int(u8, @intFromEnum(entry.kind));
    try e.int(u64, entry.size);
    try encodePath(e, entry.path);
}

pub fn decodeDirEntry(d: *wire.Decoder) DecodeError!DirEntry {
    const kind = std.enums.fromInt(FileKind, try d.int(u8)) orelse return error.Malformed;
    const size = try d.int(u64);
    const path = try decodePath(d);
    return .{ .kind = kind, .size = size, .path = path };
}

pub fn encodeResult(res: Result, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    switch (res) {
        .open => |h| try e.int(u64, @intFromEnum(h)),
        .read => |r| {
            try e.int(u8, @intFromBool(r.eof));
            try encodeInline(&e, r.data);
        },
        .write => |n| try e.int(u32, n),
        .close => {},
        .stat => |s| {
            try e.int(u8, @intFromBool(s.exists));
            try e.int(u8, @intFromEnum(s.kind));
            try e.int(u64, s.size);
        },
        .list => |l| {
            try e.int(u16, l.count);
            try e.bytes(l.raw_entries);
        },
        .remove => {},
        .rename => {},
    }
    return e.written();
}

/// Decodes a COMPLETION payload. Responses are untrusted too.
pub fn decodeResult(op: Opcode, payload: []const u8) DecodeError!Result {
    var d: wire.Decoder = .{ .bytes = payload };
    const res: Result = switch (op) {
        .open => .{ .open = try decodeHandle(&d) },
        .read => blk: {
            const eof = try decodeBool(&d);
            break :blk .{ .read = .{ .eof = eof, .data = try decodeInline(&d) } };
        },
        .write => .{ .write = try d.int(u32) },
        .close => .close,
        .stat => blk: {
            const exists = try decodeBool(&d);
            const kind = std.enums.fromInt(FileKind, try d.int(u8)) orelse return error.Malformed;
            break :blk .{ .stat = .{ .exists = exists, .kind = kind, .size = try d.int(u64) } };
        },
        .list => blk: {
            const count = try d.int(u16);
            const start_pos = d.pos;
            var i: u16 = 0;
            while (i < count) : (i += 1) {
                _ = try decodeDirEntry(&d);
            }
            break :blk .{ .list = .{ .count = count, .raw_entries = d.bytes[start_pos..d.pos] } };
        },
        .remove => .remove,
        .rename => .rename,
    };
    try d.finish();
    return res;
}

/// Accepted path syntax: flat namespace, "/" followed by 1..254 bytes, no
/// further "/" and no NUL.
pub fn validPath(path: []const u8) bool {
    if (path.len < 2 or path.len > max_path_len or path[0] != '/') return false;
    return std.mem.findAny(u8, path[1..], "/\x00") == null;
}

/// Prefix for `LIST`: empty `""`, `"/"`, or a valid flat path prefix without NUL or interior `/`.
pub fn validPrefix(prefix: []const u8) bool {
    if (prefix.len == 0) return true;
    if (prefix.len > max_path_len or prefix[0] != '/') return false;
    return std.mem.findAny(u8, prefix[1..], "/\x00") == null;
}

fn encodePath(e: *wire.Encoder, path: []const u8) wire.Encoder.Error!void {
    std.debug.assert(path.len <= max_path_len);
    try e.int(u16, @intCast(path.len));
    try e.bytes(path);
}

fn decodePath(d: *wire.Decoder) DecodeError![]const u8 {
    const len = try d.int(u16);
    const path = try d.take(len);
    if (!validPath(path)) return error.InvalidArgument;
    return path;
}

fn encodeInline(e: *wire.Encoder, data: []const u8) wire.Encoder.Error!void {
    std.debug.assert(data.len <= max_io_len);
    try e.int(u8, @intFromEnum(DataRefKind.inline_bytes));
    try e.int(u32, @intCast(data.len));
    try e.bytes(data);
}

fn decodeInline(d: *wire.Decoder) DecodeError![]const u8 {
    const kind: DataRefKind = @enumFromInt(try d.int(u8));
    switch (kind) {
        .inline_bytes => {},
        .shared_memory, .kernel_memory_object, .remote_stream => return error.UnsupportedOperation,
        _ => return error.Malformed,
    }
    const len = try d.int(u32);
    if (len > max_io_len) return error.InvalidArgument;
    return d.take(len);
}

fn decodeHandle(d: *wire.Decoder) DecodeError!FileHandle {
    const h: FileHandle = @enumFromInt(try d.int(u64));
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

/// Glue between the generic service runtime and a UFSI implementation.
/// `Impl` provides `open/read/write/close/stat(session, args) -> Result-or-ErrorCode`.
/// Decoding failures are reported as protocol errors, never panics.
pub fn dispatch(
    impl: anytype,
    session: anytype,
    opcode: u16,
    payload: []const u8,
    out: []u8,
) wire.DispatchResult {
    const req = decodeRequest(opcode, payload) catch |err| return .{ .failure = errorCode(err) };
    switch (req) {
        .read => |r| {
            // Read directly into `out[6..]` to avoid a 32 KiB stack buffer.
            // READ completion header: eof (u8) | kind (u8) | len (u32) = 6 bytes.
            if (out.len < 6 + r.length) return .{ .failure = .resource_exhausted };
            const rr = impl.read(session, r.handle, r.offset, out[6..][0..r.length]) catch |err|
                return .{ .failure = implErrorCode(err) };
            out[0] = @intFromBool(rr.eof);
            out[1] = @intFromEnum(DataRefKind.inline_bytes);
            std.mem.writeInt(u32, out[2..6], @intCast(rr.len), .little);
            return .{ .completion = out[0 .. 6 + rr.len] };
        },
        .list => |r| {
            const bytes = impl.listEncodedSession(session, r.prefix, out) catch |err|
                return .{ .failure = implErrorCode(err) };
            return .{ .completion = bytes };
        },
        else => {},
    }

    const res: ImplError!Result = switch (req) {
        .open => |r| if (impl.open(session, r.path, r.mode, r.flags)) |h| .{ .open = h } else |e| e,
        .write => |r| if (impl.write(session, r.handle, r.offset, r.data)) |n| .{ .write = n } else |e| e,
        .close => |r| if (impl.close(session, r.handle)) |_| .close else |e| e,
        .stat => |r| if (impl.statSession(session, r.path)) |st| .{ .stat = st } else |e| e,
        .remove => |r| if (impl.removeSession(session, r.path)) |_| .remove else |e| e,
        .rename => |r| if (impl.renameSession(session, r.old_path, r.new_path)) |_| .rename else |e| e,
        .read, .list => unreachable,
    };
    const ok = res catch |err| return .{ .failure = implErrorCode(err) };
    const bytes = encodeResult(ok, out) catch return .{ .failure = .internal_error };
    return .{ .completion = bytes };
}

/// Errors a UFSI implementation may return from its operations.
pub const ImplError = error{
    NotFound,
    PermissionDenied,
    InvalidHandle,
    InvalidOffset,
    ResourceExhausted,
};

pub fn implErrorCode(err: ImplError) wire.ErrorCode {
    return switch (err) {
        error.NotFound => .not_found,
        error.PermissionDenied => .permission_denied,
        error.InvalidHandle => .invalid_handle,
        error.InvalidOffset => .invalid_offset,
        error.ResourceExhausted => .resource_exhausted,
    };
}
