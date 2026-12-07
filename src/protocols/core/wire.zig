//! Layer A — transport-neutral message envelope and binary codec.
//!
//! Wire format (all integers little-endian, fixed 40-byte header):
//!
//!   off len field
//!     0   4 magic "CLRS"
//!     4   1 protocol_version (= 1)
//!     5   1 category (Category)
//!     6   2 interface id (InterfaceId)
//!     8   2 interface version
//!    10   2 opcode (interface-defined)
//!    12   8 operation id (correlation; 0 only for NOTIFICATION)
//!    20   8 source endpoint id
//!    28   8 destination endpoint id
//!    36   4 payload length (<= max_payload_len)
//!    40   N payload
//!
//! No native pointers, slices or struct layouts are ever serialized.
//! This file must not import networking, filesystem, or kernel code.
const std = @import("std");
const Io = std.Io;

pub const magic = "CLRS";
pub const protocol_version: u8 = 1;
pub const header_len = 40;
/// Hard upper bound for any payload. Receivers reject larger frames before
/// reading or allocating anything for them.
pub const max_payload_len: u32 = 64 * 1024;

/// Logical endpoint identity; independent of process memory or socket handles.
/// Scoped to a deployment's configuration (no global registry).
pub const EndpointId = u64;
/// Correlation id chosen by the requesting endpoint. Scoped to the
/// (source endpoint, connection) pair; meaningless anywhere else.
pub const OperationId = u64;

pub const InterfaceId = enum(u16) {
    /// Core session authentication handshake (handled by service runtime).
    auth = 0,
    /// Unified FileSystem Interface.
    ufsi = 1,
    /// Unified Threading Interface (goroutines, channels, select).
    uti = 2,
    /// Unified Memory Interface (reserved for future use).
    umi = 3,
    /// Unified Networking Interface (async TCP sockets).
    uni = 4,
    /// Unified Configuration Interface (key-value config with scope auth).
    uci = 5,
    /// Unified Process/Service Interface (kernel service manager).
    upi = 6,
    /// Unified Console Interface (terminal I/O capability).
    uconi = 7,
    /// Unified Service Provider Interface (user-space Wasm provider server port).
    usvc = 8,
    _,

    pub fn name(id: InterfaceId) []const u8 {
        return switch (id) {
            .auth => "auth",
            .ufsi => "ufsi",
            .uti => "uti",
            .umi => "umi",
            .uni => "uni",
            .uci => "uci",
            .upi => "upi",
            .uconi => "uconi",
            .usvc => "usvc",
            _ => "unknown",
        };
    }

    pub fn fromName(s: []const u8) ?InterfaceId {
        if (std.mem.eql(u8, s, "ufsi")) return .ufsi;
        if (std.mem.eql(u8, s, "uti")) return .uti;
        if (std.mem.eql(u8, s, "umi")) return .umi;
        if (std.mem.eql(u8, s, "uni")) return .uni;
        if (std.mem.eql(u8, s, "uci")) return .uci;
        if (std.mem.eql(u8, s, "upi")) return .upi;
        if (std.mem.eql(u8, s, "uconi")) return .uconi;
        if (std.mem.eql(u8, s, "usvc")) return .usvc;
        if (std.mem.eql(u8, s, "auth")) return .auth;
        return null;
    }
};

pub const Category = enum(u8) {
    request = 1,
    accepted = 2,
    completion = 3,
    failure = 4,
    notification = 5,
};

/// Protocol-level error codes. Never host OS errno values.
/// Non-exhaustive so that codes from newer peers decode instead of failing.
pub const ErrorCode = enum(u16) {
    // Envelope / dispatch errors (sent before acceptance).
    malformed_message = 1,
    unsupported_version = 2,
    unknown_interface = 3,
    unsupported_interface_version = 4,
    unknown_operation = 5,
    unknown_endpoint = 6,
    /// Service queue full; request was NOT accepted and may be resubmitted.
    busy = 7,
    /// Service is shutting down; request was NOT accepted.
    unavailable = 8,
    /// Session has not authenticated with a valid capability token.
    unauthenticated = 9,

    // Operation errors (normally sent after acceptance).
    not_found = 16,
    permission_denied = 17,
    invalid_handle = 18,
    invalid_offset = 19,
    unsupported_operation = 20,
    resource_exhausted = 21,
    internal_error = 22,
    invalid_argument = 23,
    channel_closed = 24,
    _,
};

pub const NotificationCode = enum(u16) {
    /// Provider is stopping; outstanding accepted operations are still completed.
    service_closing = 1,
    _,
};

pub const Header = struct {
    category: Category,
    interface: InterfaceId,
    interface_version: u16,
    opcode: u16,
    operation_id: OperationId,
    source: EndpointId,
    destination: EndpointId,
    payload_len: u32,
};

pub const HeaderError = error{
    BadMagic,
    UnsupportedVersion,
    UnknownCategory,
    Oversized,
    InvalidOperationId,
};

pub fn encodeHeader(h: Header, out: *[header_len]u8) void {
    std.debug.assert(h.payload_len <= max_payload_len);
    out[0..4].* = magic.*;
    out[4] = protocol_version;
    out[5] = @intFromEnum(h.category);
    std.mem.writeInt(u16, out[6..8], @intFromEnum(h.interface), .little);
    std.mem.writeInt(u16, out[8..10], h.interface_version, .little);
    std.mem.writeInt(u16, out[10..12], h.opcode, .little);
    std.mem.writeInt(u64, out[12..20], h.operation_id, .little);
    std.mem.writeInt(u64, out[20..28], h.source, .little);
    std.mem.writeInt(u64, out[28..36], h.destination, .little);
    std.mem.writeInt(u32, out[36..40], h.payload_len, .little);
}

/// Validates everything the envelope layer can check. Interface ids are NOT
/// rejected here: an unknown interface is a dispatch-level FAILURE, not a
/// framing violation.
pub fn decodeHeader(b: *const [header_len]u8) HeaderError!Header {
    if (!std.mem.eql(u8, b[0..4], magic)) return error.BadMagic;
    if (b[4] != protocol_version) return error.UnsupportedVersion;
    const category = std.enums.fromInt(Category, b[5]) orelse return error.UnknownCategory;
    const h: Header = .{
        .category = category,
        .interface = @enumFromInt(std.mem.readInt(u16, b[6..8], .little)),
        .interface_version = std.mem.readInt(u16, b[8..10], .little),
        .opcode = std.mem.readInt(u16, b[10..12], .little),
        .operation_id = std.mem.readInt(u64, b[12..20], .little),
        .source = std.mem.readInt(u64, b[20..28], .little),
        .destination = std.mem.readInt(u64, b[28..36], .little),
        .payload_len = std.mem.readInt(u32, b[36..40], .little),
    };
    if (h.payload_len > max_payload_len) return error.Oversized;
    if ((h.operation_id == 0) != (category == .notification)) return error.InvalidOperationId;
    return h;
}

pub const Frame = struct {
    header: Header,
    payload: []u8,
};

pub const ReadError = HeaderError || error{
    /// Peer closed cleanly at a frame boundary.
    EndOfStream,
    /// Peer closed in the middle of a frame.
    Truncated,
    ReadFailed,
};

/// Reads one frame. `payload_buf` must hold `max_payload_len` bytes; the
/// declared length is validated before any payload byte is consumed, so an
/// untrusted length can never drive an allocation or overflow.
pub fn readFrame(r: *Io.Reader, payload_buf: []u8) ReadError!Frame {
    std.debug.assert(payload_buf.len >= max_payload_len);
    r.fill(1) catch |err| return switch (err) {
        error.EndOfStream => error.EndOfStream,
        error.ReadFailed => error.ReadFailed,
    };
    var hb: [header_len]u8 = undefined;
    r.readSliceAll(&hb) catch |err| return switch (err) {
        error.EndOfStream => error.Truncated,
        error.ReadFailed => error.ReadFailed,
    };
    const h = try decodeHeader(&hb);
    const payload = payload_buf[0..h.payload_len];
    r.readSliceAll(payload) catch |err| return switch (err) {
        error.EndOfStream => error.Truncated,
        error.ReadFailed => error.ReadFailed,
    };
    return .{ .header = h, .payload = payload };
}

/// Writes and flushes one frame. Handles partial writes via `Io.Writer`.
pub fn writeFrame(w: *Io.Writer, h: Header, payload: []const u8) Io.Writer.Error!void {
    std.debug.assert(payload.len == h.payload_len);
    var hb: [header_len]u8 = undefined;
    encodeHeader(h, &hb);
    try w.writeAll(&hb);
    try w.writeAll(payload);
    try w.flush();
}

/// Bounds-checked little-endian payload decoder for untrusted bytes.
pub const Decoder = struct {
    bytes: []const u8,
    pos: usize = 0,

    pub const Error = error{Malformed};

    pub fn int(d: *Decoder, comptime T: type) Error!T {
        const n = @divExact(@typeInfo(T).int.bits, 8);
        const s = try d.take(n);
        return std.mem.readInt(T, s[0..n], .little);
    }

    pub fn take(d: *Decoder, n: usize) Error![]const u8 {
        if (d.bytes.len - d.pos < n) return error.Malformed;
        defer d.pos += n;
        return d.bytes[d.pos..][0..n];
    }

    /// Trailing bytes are rejected to keep encodings canonical.
    pub fn finish(d: *const Decoder) Error!void {
        if (d.pos != d.bytes.len) return error.Malformed;
    }
};

/// Little-endian payload encoder into a caller-provided fixed buffer.
pub const Encoder = struct {
    buf: []u8,
    len: usize = 0,

    pub const Error = error{NoSpaceLeft};

    pub fn int(e: *Encoder, comptime T: type, v: T) Error!void {
        const n = @divExact(@typeInfo(T).int.bits, 8);
        if (e.buf.len - e.len < n) return error.NoSpaceLeft;
        std.mem.writeInt(T, e.buf[e.len..][0..n], v, .little);
        e.len += n;
    }

    pub fn bytes(e: *Encoder, b: []const u8) Error!void {
        if (e.buf.len - e.len < b.len) return error.NoSpaceLeft;
        @memcpy(e.buf[e.len..][0..b.len], b);
        e.len += b.len;
    }

    pub fn written(e: *const Encoder) []u8 {
        return e.buf[0..e.len];
    }
};

/// FAILURE payload: u16 error code.
pub fn encodeFailure(code: ErrorCode) [2]u8 {
    var b: [2]u8 = undefined;
    std.mem.writeInt(u16, &b, @intFromEnum(code), .little);
    return b;
}

pub fn decodeFailure(payload: []const u8) Decoder.Error!ErrorCode {
    var d: Decoder = .{ .bytes = payload };
    const code: ErrorCode = @enumFromInt(try d.int(u16));
    try d.finish();
    return code;
}

/// NOTIFICATION payload: u16 notification code.
pub fn encodeNotification(code: NotificationCode) [2]u8 {
    return encodeFailure(@enumFromInt(@intFromEnum(code)));
}

pub fn decodeNotification(payload: []const u8) Decoder.Error!NotificationCode {
    return @enumFromInt(@intFromEnum(try decodeFailure(payload)));
}

pub const DispatchResult = union(enum) {
    completion: []u8,
    failure: ErrorCode,
};
