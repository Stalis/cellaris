//! Cellaris Boot Initrd Archive Codec (`"CLRSINIT"` v1).
//!
//! Compact, zero-dependency binary archive for loading initial Wasm service
//! modules and boot files into kernel `RamFs` on bare-metal targets.
//!
//! Wire format (little-endian):
//!   magic: [8]u8 = "CLRSINIT"
//!   version: u16 = 1
//!   count: u16
//!   entries[count]:
//!     path_len: u16
//!     data_len: u32
//!     path: [path_len]u8
//!     data: [data_len]u8
const std = @import("std");
const wire = @import("../protocols/core/wire.zig");
const ufsi = @import("../protocols/ufsi/v1.zig");

pub const magic = "CLRSINIT";
pub const format_version: u16 = 1;

pub const Entry = struct {
    path: []const u8,
    data: []const u8,
};

pub const Error = error{
    InvalidMagic,
    UnsupportedVersion,
    Malformed,
    InvalidPath,
    OutOfMemory,
};

pub fn pack(gpa: std.mem.Allocator, entries: []const Entry) Error![]u8 {
    var total: usize = magic.len + 2 + 2;
    for (entries) |ent| {
        if (!ufsi.validPath(ent.path)) return error.InvalidPath;
        total += 2 + 4 + ent.path.len + ent.data.len;
    }
    const buf = try gpa.alloc(u8, total);
    errdefer gpa.free(buf);

    var e: wire.Encoder = .{ .buf = buf };
    e.bytes(magic) catch return error.Malformed;
    e.int(u16, format_version) catch return error.Malformed;
    e.int(u16, @intCast(entries.len)) catch return error.Malformed;
    for (entries) |ent| {
        e.int(u16, @intCast(ent.path.len)) catch return error.Malformed;
        e.int(u32, @intCast(ent.data.len)) catch return error.Malformed;
        e.bytes(ent.path) catch return error.Malformed;
        e.bytes(ent.data) catch return error.Malformed;
    }
    return buf;
}

pub const Iterator = struct {
    d: wire.Decoder,
    remaining: u16,

    pub fn next(self: *Iterator) Error!?Entry {
        if (self.remaining == 0) {
            self.d.finish() catch return error.Malformed;
            return null;
        }
        const path_len = self.d.int(u16) catch return error.Malformed;
        const data_len = self.d.int(u32) catch return error.Malformed;
        const path = self.d.take(path_len) catch return error.Malformed;
        if (!ufsi.validPath(path)) return error.InvalidPath;
        const data = self.d.take(data_len) catch return error.Malformed;
        self.remaining -= 1;
        return .{ .path = path, .data = data };
    }
};

pub fn iterate(archive: []const u8) Error!Iterator {
    var d: wire.Decoder = .{ .bytes = archive };
    const hdr_magic = d.take(magic.len) catch return error.InvalidMagic;
    if (!std.mem.eql(u8, hdr_magic, magic)) return error.InvalidMagic;
    const ver = d.int(u16) catch return error.Malformed;
    if (ver != format_version) return error.UnsupportedVersion;
    const count = d.int(u16) catch return error.Malformed;
    return .{ .d = d, .remaining = count };
}

/// Unpacks all entries from `archive` into any installer implementing
/// `installModule(path, bytes) !void` (such as `kernel.Kernel`).
pub fn unpackInto(archive: []const u8, installer: anytype) !u16 {
    var it = try iterate(archive);
    var installed: u16 = 0;
    while (try it.next()) |ent| {
        try installer.installModule(ent.path, ent.data);
        installed += 1;
    }
    return installed;
}
