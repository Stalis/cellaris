//! Freestanding Cellaris Guest SDK for WebAssembly (`wasm32-freestanding`).
//!
//! Guest programs can ONLY interact with the system through the `"cellaris"` host
//! imports declared below. There is no WASI, no POSIX, no raw sockets, and no
//! ambient filesystem access.
const std = @import("std");
const protocols = @import("protocols");
pub const wire = protocols.wire;
pub const auth = protocols.auth;
pub const ufsi = protocols.ufsi;
pub const uti = protocols.uti;
pub const uni = protocols.uni;
pub const uci = protocols.uci;
pub const upi = protocols.upi;
pub const uconi = protocols.uconi;
pub const usvc = protocols.usvc;
pub const manifest = protocols.manifest;

pub const abi = struct {
    pub extern "cellaris" fn cap_count() callconv(.c) i32;
    pub extern "cellaris" fn cap_info(cap_id: i32, out_ptr: [*]u8) callconv(.c) i32;
    pub extern "cellaris" fn cap_port(cap_id: i32, out_ptr: [*]u8, out_cap: i32) callconv(.c) i32;
    pub extern "cellaris" fn submit(cap_id: i32, opcode: i32, req_ptr: [*]const u8, req_len: i32, out_op_id_ptr: [*]u8) callconv(.c) i32;
    pub extern "cellaris" fn poll(cap_id: i32, op_id: i64) callconv(.c) i32;
    pub extern "cellaris" fn wait(cap_id: i32, op_id: i64, timeout_ms: i64, out_buf_ptr: [*]u8, out_buf_cap: i32, out_meta_ptr: [*]u8) callconv(.c) i32;
    pub extern "cellaris" fn wait_any(cap_id: i32, timeout_ms: i64, out_op_id_ptr: [*]u8) callconv(.c) i32;
    pub extern "cellaris" fn abandon(cap_id: i32, op_id: i64) callconv(.c) i32;
    pub extern "cellaris" fn log(ptr: [*]const u8, len: i32) callconv(.c) i32;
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

pub fn getCapPort(cap_id: i32, buf: []u8) ?[]const u8 {
    const n = abi.cap_port(cap_id, buf.ptr, @intCast(buf.len));
    if (n < 0) return null;
    return buf[0..@intCast(n)];
}

pub fn findCapabilityByPort(interface: wire.InterfaceId, version: u16, port: []const u8) ?i32 {
    const count = abi.cap_count();
    var pbuf: [64]u8 = undefined;
    var id: i32 = 1;
    while (id <= count) : (id += 1) {
        if (getCapInfo(id)) |info| {
            if (info.interface == interface and info.version == version) {
                if (getCapPort(id, &pbuf)) |p| {
                    if (std.mem.eql(u8, p, port)) return id;
                }
            }
        }
    }
    return null;
}

pub fn findCapability(interface: wire.InterfaceId, version: u16) ?i32 {
    // Prefer the capability bound to `"default"`, falling back to the first matching interface.
    if (findCapabilityByPort(interface, version, manifest.default_port_name)) |cap| {
        return cap;
    }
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
    Unauthenticated,
    NotFound,
    InvalidHandle,
    PermissionDenied,
    InvalidOffset,
    ResourceExhausted,
    ChannelClosed,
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
        .unauthenticated => error.Unauthenticated,
        .not_found => error.NotFound,
        .invalid_handle => error.InvalidHandle,
        .permission_denied => error.PermissionDenied,
        .invalid_offset => error.InvalidOffset,
        .resource_exhausted => error.ResourceExhausted,
        .channel_closed => error.ChannelClosed,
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

    pub fn discoverPort(port: []const u8) ?UfsiClient {
        const cap = findCapabilityByPort(ufsi.interface_id, ufsi.version, port) orelse return null;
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

    pub fn list(self: UfsiClient, prefix: []const u8, out_buf: []u8) GuestError!ufsi.DirList {
        var req_buf: [ufsi.max_path_len + 8]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .list = .{ .prefix = prefix } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(ufsi.Opcode.list), payload);
        const w = try waitRaw(self.cap_id, op_id, -1, out_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = ufsi.decodeResult(.list, w.payload) catch return error.ProtocolError;
        return res.list;
    }

    pub fn remove(self: UfsiClient, path: []const u8) GuestError!void {
        var req_buf: [ufsi.max_path_len + 8]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .remove = .{ .path = path } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(ufsi.Opcode.remove), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }

    pub fn rename(self: UfsiClient, old_path: []const u8, new_path: []const u8) GuestError!void {
        var req_buf: [ufsi.max_path_len * 2 + 16]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .rename = .{ .old_path = old_path, .new_path = new_path } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(ufsi.Opcode.rename), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }
};

/// Freestanding UCI v1 client operating purely through a granted `CapId`.
pub const UciClient = struct {
    cap_id: i32,

    pub fn discover() ?UciClient {
        const cap = findCapability(uci.interface_id, uci.version) orelse return null;
        return .{ .cap_id = cap };
    }

    pub fn discoverPort(port: []const u8) ?UciClient {
        const cap = findCapabilityByPort(uci.interface_id, uci.version, port) orelse return null;
        return .{ .cap_id = cap };
    }

    pub fn whoami(self: UciClient) GuestError!auth.Principal {
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uci.Opcode.whoami), &.{});
        var resp_buf: [256]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uci.decodeResult(.whoami, w.payload) catch return error.ProtocolError;
        const info = res.whoami;
        if (info.subject.len > auth.max_subject_len or info.scope.len > auth.max_scope_len) return error.ProtocolError;
        var p: auth.Principal = .{
            .rights = info.rights,
            .subject_len = @intCast(info.subject.len),
            .scope_len = @intCast(info.scope.len),
        };
        @memcpy(p.subject_buf[0..info.subject.len], info.subject);
        @memcpy(p.scope_buf[0..info.scope.len], info.scope);
        return p;
    }

    pub fn set(self: UciClient, key: []const u8, value: []const u8) GuestError!void {
        var req_buf: [4096]u8 = undefined;
        const payload = uci.encodeRequest(.{ .set = .{ .key = key, .value = value } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uci.Opcode.set), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }

    pub fn get(self: UciClient, key: []const u8, out_buf: []u8) GuestError!?[]const u8 {
        var req_buf: [uci.max_key_len + 8]u8 = undefined;
        const payload = uci.encodeRequest(.{ .get = .{ .key = key } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uci.Opcode.get), payload);
        var resp_buf: [4096]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uci.decodeResult(.get, w.payload) catch return error.ProtocolError;
        if (!res.get.exists) return null;
        if (res.get.value.len > out_buf.len) return error.ResourceExhausted;
        @memcpy(out_buf[0..res.get.value.len], res.get.value);
        return out_buf[0..res.get.value.len];
    }

    pub fn delete(self: UciClient, key: []const u8) GuestError!bool {
        var req_buf: [uci.max_key_len + 8]u8 = undefined;
        const payload = uci.encodeRequest(.{ .delete = .{ .key = key } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uci.Opcode.delete), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uci.decodeResult(.delete, w.payload) catch return error.ProtocolError;
        return res.delete.existed;
    }

    pub fn list(self: UciClient, prefix: []const u8, out_buf: []u8) GuestError!uci.KeyList {
        var req_buf: [uci.max_key_len + 8]u8 = undefined;
        const payload = uci.encodeRequest(.{ .list = .{ .prefix = prefix } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uci.Opcode.list), payload);
        const w = try waitRaw(self.cap_id, op_id, -1, out_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uci.decodeResult(.list, w.payload) catch return error.ProtocolError;
        return res.list;
    }
};

/// Freestanding Go-style UTI v1 client (goroutines, channels, select, timers).
pub const UtiClient = struct {
    cap_id: i32,

    pub const GoroutineFn = *const fn (u64) callconv(.c) i64;

    pub const SelectOutcome = struct {
        selected_arm: u8,
        closed: bool,
        data: []const u8,

        pub fn isDefault(self: SelectOutcome) bool {
            return self.selected_arm == uti.select_default_arm;
        }
    };

    pub fn discover() ?UtiClient {
        const cap = findCapability(uti.interface_id, uti.version) orelse return null;
        return .{ .cap_id = cap };
    }

    pub fn spawn(self: UtiClient, func: GoroutineFn, arg: u64) GuestError!uti.GoroutineId {
        return self.spawnWithStack(func, arg, 0);
    }

    pub fn spawnWithStack(self: UtiClient, func: GoroutineFn, arg: u64, stack_size: u32) GuestError!uti.GoroutineId {
        var req_buf: [32]u8 = undefined;
        const payload = uti.encodeRequest(.{ .spawn = .{
            .func_ref = @intCast(@intFromPtr(func)),
            .arg = arg,
            .stack_size = stack_size,
        } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uti.Opcode.spawn), payload);
        var resp_buf: [32]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uti.decodeResult(.spawn, w.payload) catch return error.ProtocolError;
        return res.spawn;
    }

    pub fn yield(self: UtiClient) GuestError!void {
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uti.Opcode.yield), &.{});
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }

    pub fn sleep(self: UtiClient, duration_ms: u64) GuestError!void {
        var req_buf: [16]u8 = undefined;
        const payload = uti.encodeRequest(.{ .sleep = .{ .duration_ms = duration_ms } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uti.Opcode.sleep), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }

    pub fn join(self: UtiClient, gid: uti.GoroutineId) GuestError!i64 {
        var req_buf: [16]u8 = undefined;
        const payload = uti.encodeRequest(.{ .join = .{ .gid = gid } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uti.Opcode.join), payload);
        var resp_buf: [32]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uti.decodeResult(.join, w.payload) catch return error.ProtocolError;
        return res.join;
    }

    pub fn selfId(self: UtiClient) GuestError!uti.GoroutineId {
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uti.Opcode.self_id), &.{});
        var resp_buf: [32]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uti.decodeResult(.self_id, w.payload) catch return error.ProtocolError;
        return res.self_id;
    }

    pub fn chanCreate(self: UtiClient, capacity: u32) GuestError!uti.ChanHandle {
        var req_buf: [16]u8 = undefined;
        const payload = uti.encodeRequest(.{ .chan_create = .{ .capacity = capacity } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uti.Opcode.chan_create), payload);
        var resp_buf: [32]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uti.decodeResult(.chan_create, w.payload) catch return error.ProtocolError;
        return res.chan_create;
    }

    pub fn chanSend(self: UtiClient, handle: uti.ChanHandle, data: []const u8) GuestError!void {
        var req_buf: [4096]u8 = undefined;
        const payload = uti.encodeRequest(.{ .chan_send = .{ .handle = handle, .data = data } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uti.Opcode.chan_send), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }

    /// Receives from channel. Returns `null` when channel is closed & drained.
    pub fn chanRecv(self: UtiClient, handle: uti.ChanHandle, out_buf: []u8) GuestError!?[]const u8 {
        var req_buf: [16]u8 = undefined;
        const payload = uti.encodeRequest(.{ .chan_recv = .{ .handle = handle } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uti.Opcode.chan_recv), payload);
        var resp_buf: [4096]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uti.decodeResult(.chan_recv, w.payload) catch return error.ProtocolError;
        if (res.chan_recv.closed) return null;
        const n = res.chan_recv.data.len;
        if (n > out_buf.len) return error.ResourceExhausted;
        @memcpy(out_buf[0..n], res.chan_recv.data);
        return out_buf[0..n];
    }

    pub fn chanClose(self: UtiClient, handle: uti.ChanHandle) GuestError!void {
        var req_buf: [16]u8 = undefined;
        const payload = uti.encodeRequest(.{ .chan_close = .{ .handle = handle } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uti.Opcode.chan_close), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }

    pub fn chanSelect(self: UtiClient, non_blocking: bool, arms: []const uti.SelectArm, out_buf: []u8) GuestError!SelectOutcome {
        var req_buf: [4096]u8 = undefined;
        const payload = uti.encodeRequest(.{ .chan_select = .{
            .non_blocking = non_blocking,
            .arms = arms,
        } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uti.Opcode.chan_select), payload);
        var resp_buf: [4096]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uti.decodeResult(.chan_select, w.payload) catch return error.ProtocolError;
        const n = res.chan_select.data.len;
        if (n > out_buf.len) return error.ResourceExhausted;
        @memcpy(out_buf[0..n], res.chan_select.data);
        return .{
            .selected_arm = res.chan_select.selected_arm,
            .closed = res.chan_select.closed,
            .data = out_buf[0..n],
        };
    }
};

/// Freestanding UNI v1 client (TCP listener & stream networking over Cellaris ABI).
pub const UniClient = struct {
    cap_id: i32,

    pub const ListenResult = struct {
        listener: uni.NetHandle,
        bound_port: u16,
    };

    pub const AcceptResult = struct {
        conn: uni.NetHandle,
        peer: []const u8,
    };

    pub const RecvResult = struct {
        eof: bool,
        data: []const u8,
    };

    pub fn discover() ?UniClient {
        const cap = findCapability(uni.interface_id, uni.version) orelse return null;
        return .{ .cap_id = cap };
    }

    pub fn discoverPort(port: []const u8) ?UniClient {
        const cap = findCapabilityByPort(uni.interface_id, uni.version, port) orelse return null;
        return .{ .cap_id = cap };
    }

    pub fn listen(self: UniClient, host: []const u8, port: u16) GuestError!ListenResult {
        var req_buf: [uni.max_addr_len + 8]u8 = undefined;
        const payload = uni.encodeRequest(.{ .listen = .{ .host = host, .port = port } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uni.Opcode.listen), payload);
        var resp_buf: [32]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uni.decodeResult(.listen, w.payload) catch return error.ProtocolError;
        return .{ .listener = res.listen.listener, .bound_port = res.listen.bound_port };
    }

    pub fn accept(self: UniClient, listener: uni.NetHandle, peer_buf: []u8) GuestError!AcceptResult {
        var req_buf: [16]u8 = undefined;
        const payload = uni.encodeRequest(.{ .accept = .{ .listener = listener } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uni.Opcode.accept), payload);
        var resp_buf: [uni.max_addr_len + 32]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uni.decodeResult(.accept, w.payload) catch return error.ProtocolError;
        const n = @min(res.accept.peer.len, peer_buf.len);
        @memcpy(peer_buf[0..n], res.accept.peer[0..n]);
        return .{ .conn = res.accept.conn, .peer = peer_buf[0..n] };
    }

    pub fn recv(self: UniClient, conn: uni.NetHandle, out_buf: []u8) GuestError!RecvResult {
        const cap_len: u32 = @intCast(@min(out_buf.len, 4096));
        var req_buf: [16]u8 = undefined;
        const payload = uni.encodeRequest(.{ .recv = .{ .conn = conn, .max_len = cap_len } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uni.Opcode.recv), payload);
        var resp_buf: [4096 + 16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uni.decodeResult(.recv, w.payload) catch return error.ProtocolError;
        const n = res.recv.data.len;
        if (n > out_buf.len) return error.ResourceExhausted;
        @memcpy(out_buf[0..n], res.recv.data);
        return .{ .eof = res.recv.eof, .data = out_buf[0..n] };
    }

    pub fn send(self: UniClient, conn: uni.NetHandle, data: []const u8) GuestError!u32 {
        var sent_total: u32 = 0;
        var pos: usize = 0;
        while (pos < data.len) {
            const chunk_len = @min(data.len - pos, 4000);
            const chunk = data[pos..][0..chunk_len];
            var req_buf: [4096]u8 = undefined;
            const payload = uni.encodeRequest(.{ .send = .{ .conn = conn, .data = chunk } }, &req_buf) catch return error.ProtocolError;
            const op_id = try submitRaw(self.cap_id, @intFromEnum(uni.Opcode.send), payload);
            var resp_buf: [16]u8 = undefined;
            const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
            if (w.meta.kind == 1) return mapWireErr(w.meta.value);
            if (w.meta.kind != 0) return error.OutcomeUnknown;
            const res = uni.decodeResult(.send, w.payload) catch return error.ProtocolError;
            sent_total += res.send;
            pos += chunk_len;
        }
        return sent_total;
    }

    pub fn close(self: UniClient, handle: uni.NetHandle) GuestError!void {
        var req_buf: [16]u8 = undefined;
        const payload = uni.encodeRequest(.{ .close = .{ .handle = handle } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uni.Opcode.close), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }
};

/// Freestanding UPI v1 client (Unified Process & Service Interface).
pub const UpiClient = struct {
    cap_id: i32,

    pub fn discover() ?UpiClient {
        const cap = findCapability(upi.interface_id, upi.version) orelse return null;
        return .{ .cap_id = cap };
    }

    pub fn spawn(self: UpiClient, req: upi.SpawnRequest) GuestError!upi.ServiceId {
        var req_buf: [1024]u8 = undefined;
        const payload = upi.encodeRequest(.{ .spawn = req }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.spawn), payload);
        var resp_buf: [32]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = upi.decodeResult(.spawn, w.payload) catch return error.ProtocolError;
        return res.spawn;
    }

    pub fn list(self: UpiClient, out_buf: []u8) GuestError!upi.ServiceList {
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.list), &.{});
        const w = try waitRaw(self.cap_id, op_id, -1, out_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = upi.decodeResult(.list, w.payload) catch return error.ProtocolError;
        return res.list;
    }

    pub fn info(self: UpiClient, id: upi.ServiceId, out_buf: []u8) GuestError!upi.ServiceInfo {
        var req_buf: [16]u8 = undefined;
        const payload = upi.encodeRequest(.{ .info = .{ .id = id } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.info), payload);
        const w = try waitRaw(self.cap_id, op_id, -1, out_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = upi.decodeResult(.info, w.payload) catch return error.ProtocolError;
        return res.info;
    }

    pub fn wait(self: UpiClient, id: upi.ServiceId) GuestError!upi.WaitResult {
        var req_buf: [16]u8 = undefined;
        const payload = upi.encodeRequest(.{ .wait = .{ .id = id } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.wait), payload);
        var resp_buf: [32]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = upi.decodeResult(.wait, w.payload) catch return error.ProtocolError;
        return res.wait;
    }

    pub fn stop(self: UpiClient, id: upi.ServiceId) GuestError!void {
        var req_buf: [16]u8 = undefined;
        const payload = upi.encodeRequest(.{ .stop = .{ .id = id } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.stop), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }

    pub fn restart(self: UpiClient, id: upi.ServiceId) GuestError!void {
        var req_buf: [16]u8 = undefined;
        const payload = upi.encodeRequest(.{ .restart = .{ .id = id } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.restart), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }

    pub fn logs(self: UpiClient, id: upi.ServiceId, offset: u32, out_buf: []u8) GuestError!upi.LogsResult {
        var req_buf: [24]u8 = undefined;
        const payload = upi.encodeRequest(.{ .logs = .{
            .id = id,
            .offset = offset,
            .max_len = @intCast(@min(out_buf.len, 4096)),
        } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.logs), payload);
        var resp_buf: [4096 + 16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = upi.decodeResult(.logs, w.payload) catch return error.ProtocolError;
        const n = @min(res.logs.data.len, out_buf.len);
        @memcpy(out_buf[0..n], res.logs.data[0..n]);
        return .{ .total_len = res.logs.total_len, .data = out_buf[0..n] };
    }

    pub fn register(self: UpiClient, req: upi.RegisterRequest, out_buf: []u8) GuestError![]const u8 {
        var req_buf: [512]u8 = undefined;
        const payload = upi.encodeRequest(.{ .register = req }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.register), payload);
        var resp_buf: [4096 + 16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = upi.decodeResult(.register, w.payload) catch return error.ProtocolError;
        const n = @min(res.register.len, out_buf.len);
        @memcpy(out_buf[0..n], res.register[0..n]);
        return out_buf[0..n];
    }

    pub fn inspect(self: UpiClient, target: []const u8, out_buf: []u8) GuestError![]const u8 {
        var req_buf: [300]u8 = undefined;
        const payload = upi.encodeRequest(.{ .inspect = .{ .target = target } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.inspect), payload);
        var resp_buf: [4096 + 16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = upi.decodeResult(.inspect, w.payload) catch return error.ProtocolError;
        const n = @min(res.inspect.len, out_buf.len);
        @memcpy(out_buf[0..n], res.inspect[0..n]);
        return out_buf[0..n];
    }

    pub fn bind(self: UpiClient, req: upi.BindRequest, out_buf: []u8) GuestError![]const u8 {
        var req_buf: [512]u8 = undefined;
        const payload = upi.encodeRequest(.{ .bind = req }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.bind), payload);
        var resp_buf: [1024 + 16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = upi.decodeResult(.bind, w.payload) catch return error.ProtocolError;
        const n = @min(res.bind.len, out_buf.len);
        @memcpy(out_buf[0..n], res.bind[0..n]);
        return out_buf[0..n];
    }

    pub fn unbind(self: UpiClient, service_name: []const u8, port_name: []const u8) GuestError!void {
        var req_buf: [256]u8 = undefined;
        const payload = upi.encodeRequest(.{ .unbind = .{ .service_name = service_name, .port_name = port_name } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.unbind), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }

    pub fn providers(self: UpiClient, out_buf: []u8) GuestError![]const u8 {
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.providers), &.{});
        var resp_buf: [4096 + 16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = upi.decodeResult(.providers, w.payload) catch return error.ProtocolError;
        const n = @min(res.providers.len, out_buf.len);
        @memcpy(out_buf[0..n], res.providers[0..n]);
        return out_buf[0..n];
    }

    pub fn createVolume(self: UpiClient, name: []const u8) GuestError!void {
        var req_buf: [128]u8 = undefined;
        const payload = upi.encodeRequest(.{ .create_volume = .{ .name = name } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.create_volume), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }

    pub fn setDefault(self: UpiClient, iface: wire.InterfaceId, target_uri: []const u8) GuestError!void {
        var req_buf: [256]u8 = undefined;
        const payload = upi.encodeRequest(.{ .set_default = .{ .interface = iface, .target_uri = target_uri } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.set_default), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }

    pub fn startUnit(self: UpiClient, name: []const u8) GuestError!upi.ServiceId {
        var req_buf: [128]u8 = undefined;
        const payload = upi.encodeRequest(.{ .start_unit = .{ .name = name } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.start_unit), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = upi.decodeResult(.start_unit, w.payload) catch return error.ProtocolError;
        return res.start_unit;
    }

    pub fn loadModule(self: UpiClient, path: []const u8, alias: []const u8, out_buf: []u8) GuestError![]const u8 {
        var req_buf: [512]u8 = undefined;
        const payload = upi.encodeRequest(.{ .load_module = .{ .path = path, .alias = alias } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.load_module), payload);
        var resp_buf: [4096 + 16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = upi.decodeResult(.load_module, w.payload) catch return error.ProtocolError;
        const n = @min(res.load_module.len, out_buf.len);
        @memcpy(out_buf[0..n], res.load_module[0..n]);
        return out_buf[0..n];
    }

    pub fn unloadModule(self: UpiClient, name: []const u8) GuestError!void {
        var req_buf: [128]u8 = undefined;
        const payload = upi.encodeRequest(.{ .unload_module = .{ .name = name } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.unload_module), payload);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }

    pub fn listModules(self: UpiClient, out_buf: []u8) GuestError![]const u8 {
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.list_modules), &.{});
        var resp_buf: [4096 + 16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = upi.decodeResult(.list_modules, w.payload) catch return error.ProtocolError;
        const n = @min(res.list_modules.len, out_buf.len);
        @memcpy(out_buf[0..n], res.list_modules[0..n]);
        return out_buf[0..n];
    }

    pub fn cloneUnit(self: UpiClient, req: upi.CloneRequest, out_buf: []u8) GuestError![]const u8 {
        var req_buf: [256]u8 = undefined;
        const payload = upi.encodeRequest(.{ .clone_unit = req }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(upi.Opcode.clone_unit), payload);
        var resp_buf: [4096 + 16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = upi.decodeResult(.clone_unit, w.payload) catch return error.ProtocolError;
        const n = @min(res.clone_unit.len, out_buf.len);
        @memcpy(out_buf[0..n], res.clone_unit[0..n]);
        return out_buf[0..n];
    }
};

/// Freestanding UConI v1 client (Unified Console Interface).
pub const UConIClient = struct {
    cap_id: i32,

    pub fn discover() ?UConIClient {
        const cap = findCapability(uconi.interface_id, uconi.version) orelse return null;
        return .{ .cap_id = cap };
    }

    pub fn discoverPort(port: []const u8) ?UConIClient {
        const cap = findCapabilityByPort(uconi.interface_id, uconi.version, port) orelse return null;
        return .{ .cap_id = cap };
    }

    pub fn write(self: UConIClient, data: []const u8) GuestError!void {
        var pos: usize = 0;
        while (pos < data.len) {
            const chunk = data[pos..][0..@min(data.len - pos, 2000)];
            var req_buf: [2048]u8 = undefined;
            const payload = uconi.encodeRequest(.{ .write = .{ .data = chunk } }, &req_buf) catch return error.ProtocolError;
            const op_id = try submitRaw(self.cap_id, @intFromEnum(uconi.Opcode.write), payload);
            var resp_buf: [16]u8 = undefined;
            const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
            if (w.meta.kind == 1) return mapWireErr(w.meta.value);
            if (w.meta.kind != 0) return error.OutcomeUnknown;
            pos += chunk.len;
        }
    }

    pub fn printFmt(self: UConIClient, comptime fmt: []const u8, args: anytype) void {
        var buf: [512]u8 = undefined;
        const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
        self.write(s) catch {};
    }

    /// Reads one line (CR/LF stripped). Returns `null` on EOF.
    pub fn readLine(self: UConIClient, out_buf: []u8) GuestError!?[]const u8 {
        var req_buf: [8]u8 = undefined;
        const cap_len: u32 = @intCast(@min(out_buf.len, 2048));
        const payload = uconi.encodeRequest(.{ .read_line = .{ .max_len = cap_len } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(uconi.Opcode.read_line), payload);
        var resp_buf: [2048 + 16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = uconi.decodeResult(.read_line, w.payload) catch return error.ProtocolError;
        if (res.read_line.eof) return null;
        const n = @min(res.read_line.line.len, out_buf.len);
        @memcpy(out_buf[0..n], res.read_line.line[0..n]);
        return out_buf[0..n];
    }
};

/// Freestanding USVC v1 server client (handles requests arriving on a `[[provides]]` port).
pub const UsvcServer = struct {
    cap_id: i32,

    pub fn discoverPort(port: []const u8) ?UsvcServer {
        const cap = findCapabilityByPort(usvc.interface_id, usvc.version, port) orelse return null;
        return .{ .cap_id = cap };
    }

    pub fn discover() ?UsvcServer {
        const cap = findCapability(usvc.interface_id, usvc.version) orelse return null;
        return .{ .cap_id = cap };
    }

    /// Waits asynchronously for the next incoming request on this provided port.
    /// Slices inside the returned `IncomingRequest` borrow from `out_buf`.
    pub fn recv(self: UsvcServer, out_buf: []u8) GuestError!usvc.IncomingRequest {
        const op_id = try submitRaw(self.cap_id, @intFromEnum(usvc.Opcode.recv), &.{});
        const w = try waitRaw(self.cap_id, op_id, -1, out_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
        const res = usvc.decodeResult(.recv, w.payload) catch return error.ProtocolError;
        return res.recv;
    }

    pub fn replyOk(self: UsvcServer, req_id: u64, payload: []const u8) GuestError!void {
        var req_buf: [8 + 4 + 4096]u8 = undefined;
        const enc = usvc.encodeRequest(.{ .reply_ok = .{ .req_id = req_id, .payload = payload } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(usvc.Opcode.reply_ok), enc);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }

    pub fn replyErr(self: UsvcServer, req_id: u64, code: wire.ErrorCode) GuestError!void {
        var req_buf: [16]u8 = undefined;
        const enc = usvc.encodeRequest(.{ .reply_err = .{ .req_id = req_id, .code = code } }, &req_buf) catch return error.ProtocolError;
        const op_id = try submitRaw(self.cap_id, @intFromEnum(usvc.Opcode.reply_err), enc);
        var resp_buf: [16]u8 = undefined;
        const w = try waitRaw(self.cap_id, op_id, -1, &resp_buf);
        if (w.meta.kind == 1) return mapWireErr(w.meta.value);
        if (w.meta.kind != 0) return error.OutcomeUnknown;
    }
};
