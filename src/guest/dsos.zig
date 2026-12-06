//! Freestanding DSOS Guest SDK for WebAssembly (`wasm32-freestanding`).
//!
//! Guest programs can ONLY interact with the system through the `"dsos"` host
//! imports declared below. There is no WASI, no POSIX, no raw sockets, and no
//! ambient filesystem access.
const std = @import("std");
const protocols = @import("protocols");
pub const wire = protocols.wire;
pub const ufsi = protocols.ufsi;

pub const abi = struct {
    pub extern "dsos" fn cap_count() callconv(.c) i32;
    pub extern "dsos" fn cap_info(cap_id: i32, out_ptr: [*]u8) callconv(.c) i32;
    pub extern "dsos" fn submit(cap_id: i32, opcode: i32, req_ptr: [*]const u8, req_len: i32, out_op_id_ptr: [*]u8) callconv(.c) i32;
    pub extern "dsos" fn poll(cap_id: i32, op_id: i64) callconv(.c) i32;
    pub extern "dsos" fn wait(cap_id: i32, op_id: i64, timeout_ms: i64, out_buf_ptr: [*]u8, out_buf_cap: i32, out_meta_ptr: [*]u8) callconv(.c) i32;
    pub extern "dsos" fn wait_any(cap_id: i32, timeout_ms: i64, out_op_id_ptr: [*]u8) callconv(.c) i32;
    pub extern "dsos" fn abandon(cap_id: i32, op_id: i64) callconv(.c) i32;
    pub extern "dsos" fn log(ptr: [*]const u8, len: i32) callconv(.c) i32;
};

pub const CapInfo = struct {
    interface: wire.InterfaceId,
    version: u16,
};

pub const WaitMeta = struct {
    kind: u32, // 0=completed, 1=failed, 2=outcome_unknown
    value: u32, // payload_len if completed, ErrorCode if failed
    accepted: bool,
};

pub fn logStr(msg: []const u8) void {
    _ = abi.log(msg.ptr, @intCast(msg.len));
}

pub fn logFmt(comptime fmt: []const u8, args: anytype) void {
    var buf: [256]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
    logStr(s);
}

pub fn getCapInfo(cap_id: i32) ?CapInfo {
    var buf: [8]u8 = undefined;
    if (abi.cap_info(cap_id, &buf) != 0) return null;
    return .{
        .interface = @enumFromInt(std.mem.readInt(u16, buf[0..2], .little)),
        .version = std.mem.readInt(u16, buf[2..4], .little),
    };
}

pub fn findCapability(interface: wire.InterfaceId, version: u16) ?i32 {
    const count = abi.cap_count();
    var id: i32 = 1;
    while (id <= count) : (id += 1) {
        if (getCapInfo(id)) |info| {
            if (info.interface == interface and info.version == version) return id;
        }
    }
    return null;
}

pub const GuestError = error{
    AbiFailed,
    ProtocolError,
    ServiceFailed,
    OutcomeUnknown,
    NotFound,
    InvalidHandle,
    PermissionDenied,
    InvalidOffset,
    ResourceExhausted,
};

pub fn submitRaw(cap_id: i32, opcode: u16, payload: []const u8) GuestError!u64 {
    var out_id: [8]u8 = undefined;
    const rc = abi.submit(cap_id, @intCast(opcode), payload.ptr, @intCast(payload.len), &out_id);
    if (rc != 0) return error.AbiFailed;
    return std.mem.readInt(u64, &out_id, .little);
}

pub fn waitAnyRaw(cap_id: i32, timeout_ms: i64) GuestError!u64 {
    var out_id: [8]u8 = undefined;
    const rc = abi.wait_any(cap_id, timeout_ms, &out_id);
    if (rc != 0) return error.AbiFailed;
    return std.mem.readInt(u64, &out_id, .little);
}

pub fn waitRaw(cap_id: i32, op_id: u64, timeout_ms: i64, out_buf: []u8) GuestError!struct { meta: WaitMeta, payload: []const u8 } {
    var meta_bytes: [12]u8 = undefined;
    const rc = abi.wait(cap_id, @bitCast(op_id), timeout_ms, out_buf.ptr, @intCast(out_buf.len), &meta_bytes);
    if (rc != 0) return error.AbiFailed;
    const kind = std.mem.readInt(u32, meta_bytes[0..4], .little);
    const val = std.mem.readInt(u32, meta_bytes[4..8], .little);
    const acc = std.mem.readInt(u32, meta_bytes[8..12], .little) != 0;
    const meta: WaitMeta = .{ .kind = kind, .value = val, .accepted = acc };
    if (kind == 0) {
        return .{ .meta = meta, .payload = out_buf[0..val] };
    }
    return .{ .meta = meta, .payload = &.{} };
}

fn mapWireErr(code: u32) GuestError {
    const ec: wire.ErrorCode = @enumFromInt(@as(u16, @truncate(code)));
    return switch (ec) {
        .not_found => error.NotFound,
        .invalid_handle => error.InvalidHandle,
        .permission_denied => error.PermissionDenied,
        .invalid_offset => error.InvalidOffset,
        .resource_exhausted => error.ResourceExhausted,
        else => error.ServiceFailed,
    };
}

/// Freestanding UFSI v1 client operating purely through a granted `CapId`.
pub const UfsiClient = struct {
    cap_id: i32,

    pub fn discover() ?UfsiClient {
        const cap = findCapability(ufsi.interface_id, ufsi.version) orelse return null;
        return .{ .cap_id = cap };
    }

    pub fn statAsync(self: UfsiClient, path: []const u8) GuestError!u64 {
        var req_buf: [ufsi.max_path_len + 8]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .stat = .{ .path = path } }, &req_buf) catch return error.ProtocolError;
        return submitRaw(self.cap_id, @intFromEnum(ufsi.Opcode.stat), payload);
    }

    pub fn stat(self: UfsiClient, path: []const u8) GuestError!ufsi.Stat {
        const op_id = try self.statAsync(path);
        var resp_buf: [64]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = ufsi.decodeResult(.stat, w.payload) catch return error.ProtocolError;
        return res.stat;
    }

    pub fn open(self: UfsiClient, path: []const u8, mode: ufsi.AccessMode, flags: ufsi.OpenFlags) GuestError!ufsi.FileHandle {
        var req_buf: [ufsi.max_path_len + 8]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .open = .{ .path = path, .mode = mode, .flags = flags } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(ufsi.Opcode.open), payload);
        var resp_buf: [32]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = ufsi.decodeResult(.open, w.payload) catch return error.ProtocolError;
        return res.open;
    }

    pub fn writeChunk(self: UfsiClient, handle: ufsi.FileHandle, offset: u64, data: []const u8) GuestError!u32 {
        var req_buf: [4096]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .write = .{ .handle = handle, .offset = offset, .data = data } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(ufsi.Opcode.write), payload);
        var resp_buf: [32]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = ufsi.decodeResult(.write, w.payload) catch return error.ProtocolError;
        return res.write;
    }

    pub fn readChunk(self: UfsiClient, handle: ufsi.FileHandle, offset: u64, out: []u8) GuestError!struct { len: usize, eof: bool } {
        var req_buf: [32]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .read = .{ .handle = handle, .offset = offset, .length = @intCast(out.len) } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(ufsi.Opcode.read), payload);
        var resp_buf: [4096]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = ufsi.decodeResult(.read, w.payload) catch return error.ProtocolError;
        const n = res.read.data.len;
        if (n > out.len) return error.ProtocolError;
        @memcpy(out[0..n], res.read.data);
        return .{ .len = n, .eof = res.read.eof };
    }

    pub fn close(self: UfsiClient, handle: ufsi.FileHandle) GuestError!void {
        var req_buf: [16]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .close = .{ .handle = handle } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(ufsi.Opcode.close), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }
};
