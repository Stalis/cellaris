//! Built-in Static Native Kernel Module: `kmod://kvconfig` (`UCI v1`).
//!
//! Exposes Cellaris's `KvConfig` key-value configuration store through the
//! standard `cellaris_kmod_v1` C ABI so isolated KV stores can be instantiated
//! via `svc register kmod://kvconfig --name <name>` + `svc start <name>`.
const std = @import("std");
const wire = @import("../../protocols/core/wire.zig");
const auth = @import("../../protocols/core/auth.zig");
const kvconfig = @import("kvconfig.zig");
const kmod = @import("../../kernel/kmod_abi.zig");

pub const manifest_toml =
    \\id = "kvconfig"
    \\description = "In-memory UCI v1 key-value configuration kernel module"
    \\kind = "daemon"
    \\
    \\[[provides]]
    \\port = "default"
    \\
    \\  [provides.protocol]
    \\  id = "uci"
    \\  version = "v1"
    \\  capabilities = [
    \\    "uci:Read",
    \\    "uci:Write",
    \\    "uci:Delete",
    \\    "uci:List"
    \\  ]
;

const HostAllocator = struct {
    host: *const kmod.HostApi,

    fn allocator(self: *HostAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = allocFn,
        .resize = std.mem.Allocator.noResize,
        .remap = std.mem.Allocator.noRemap,
        .free = freeFn,
    };

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, _: usize) ?[*]u8 {
        const self: *HostAllocator = @ptrCast(@alignCast(ctx));
        const raw = self.host.alloc(self.host.ctx, len, alignment.toByteUnits()) orelse return null;
        return @ptrCast(raw);
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, _: usize) void {
        const self: *HostAllocator = @ptrCast(@alignCast(ctx));
        self.host.free(self.host.ctx, memory.ptr, memory.len, alignment.toByteUnits());
    }
};

const KvInstance = struct {
    host: kmod.HostApi,
    host_alloc: HostAllocator,
    store: kvconfig.KvConfig,
    sessions: std.AutoHashMapUnmanaged(u64, *kvconfig.SessionState) = .empty,

    fn gpa(self: *KvInstance) std.mem.Allocator {
        return self.host_alloc.allocator();
    }
};

fn makePrincipal(rights_bits: u16, scope: []const u8) auth.Principal {
    var p: auth.Principal = .{ .rights = auth.Rights.fromInt(rights_bits) };
    const n = @min(scope.len, auth.max_scope_len);
    @memcpy(p.scope_buf[0..n], scope[0..n]);
    p.scope_len = @intCast(n);
    return p;
}

fn createCb(host: *const kmod.HostApi) callconv(.c) ?*anyopaque {
    const raw = host.alloc(host.ctx, @sizeOf(KvInstance), @alignOf(KvInstance)) orelse return null;
    const inst: *KvInstance = @ptrCast(@alignCast(raw));
    inst.host = host.*;
    inst.host_alloc = .{ .host = &inst.host };
    inst.store = kvconfig.KvConfig.initFreestanding(inst.gpa(), .{});
    inst.sessions = .empty;
    const msg = "kmod://kvconfig instance initialized";
    inst.host.log(inst.host.ctx, msg.ptr, msg.len);
    return inst;
}

fn destroyCb(raw: *anyopaque) callconv(.c) void {
    const inst: *KvInstance = @ptrCast(@alignCast(raw));
    const a = inst.gpa();
    var it = inst.sessions.iterator();
    while (it.next()) |kv| {
        inst.store.deinitSession(kv.value_ptr.*);
        a.destroy(kv.value_ptr.*);
    }
    inst.sessions.deinit(a);
    inst.store.deinit();
    const h = inst.host;
    h.free(h.ctx, inst, @sizeOf(KvInstance), @alignOf(KvInstance));
}

fn onSessionOpenCb(raw: *anyopaque, sid: u64, rights: u16, scope_ptr: [*]const u8, scope_len: usize) callconv(.c) void {
    const inst: *KvInstance = @ptrCast(@alignCast(raw));
    if (inst.sessions.get(sid) != null) return;
    const a = inst.gpa();
    const sess = a.create(kvconfig.SessionState) catch return;
    inst.store.initSession(sess);
    inst.store.onAuthenticated(sess, makePrincipal(rights, scope_ptr[0..scope_len]));
    inst.sessions.put(a, sid, sess) catch {
        inst.store.deinitSession(sess);
        a.destroy(sess);
    };
}

fn onSessionCloseCb(raw: *anyopaque, sid: u64) callconv(.c) void {
    const inst: *KvInstance = @ptrCast(@alignCast(raw));
    if (inst.sessions.fetchRemove(sid)) |kv| {
        inst.store.deinitSession(kv.value);
        inst.gpa().destroy(kv.value);
    }
}

fn handleRequestCb(raw: *anyopaque, req: *const kmod.ReqContext, out_buf: [*]u8, out_cap: u32) callconv(.c) kmod.Reply {
    const inst: *KvInstance = @ptrCast(@alignCast(raw));
    const sess = inst.sessions.get(req.session_id) orelse blk: {
        onSessionOpenCb(raw, req.session_id, req.rights, req.scope, req.scope_len);
        break :blk inst.sessions.get(req.session_id) orelse return .{
            .status = @intFromEnum(wire.ErrorCode.resource_exhausted),
            .out_len = 0,
        };
    };
    const res = inst.store.handle(sess, req.opcode, req.payload[0..req.payload_len], out_buf[0..out_cap]);
    return switch (res) {
        .completion => |bytes| .{ .status = 0, .out_len = @intCast(bytes.len) },
        .failure => |code| .{ .status = @intFromEnum(code), .out_len = 0 },
    };
}

pub const descriptor: kmod.ModuleDesc = .{
    .abi_version = kmod.abi_version,
    .manifest_toml = manifest_toml.ptr,
    .manifest_len = manifest_toml.len,
    .create = createCb,
    .destroy = destroyCb,
    .on_session_open = onSessionOpenCb,
    .on_session_close = onSessionCloseCb,
    .handle_request = handleRequestCb,
    .step = null,
};
