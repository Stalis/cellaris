//! Built-in Static Native Kernel Module: `kmod://ramfs` (`UFSI v1`).
//!
//! Exposes Cellaris's in-memory `RamFs` through the standard `cellaris_kmod_v1`
//! C ABI so users can register and launch any number of isolated filesystem
//! instances via `svc register kmod://ramfs --name <vol>` + `svc start <vol>`.
const std = @import("std");
const wire = @import("../../protocols/core/wire.zig");
const auth = @import("../../protocols/core/auth.zig");
const ramfs = @import("ramfs.zig");
const kmod = @import("../../kernel/kmod_abi.zig");

pub const manifest_toml =
    \\id = "ramfs"
    \\description = "In-memory UFSI v1 filesystem kernel module"
    \\kind = "daemon"
    \\
    \\[[provides]]
    \\port = "default"
    \\
    \\  [provides.protocol]
    \\  id = "ufsi"
    \\  version = "v1"
    \\  capabilities = [
    \\    "ufsi:Read",
    \\    "ufsi:Write",
    \\    "ufsi:Append",
    \\    "ufsi:Traverse",
    \\    "ufsi:Delete"
    \\  ]
;

/// Allocator adapter delegating to `CellarisHostApi.alloc` / `free` (QuotaAllocator-enforced).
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

const RamFsInstance = struct {
    host: kmod.HostApi,
    host_alloc: HostAllocator,
    fs: ramfs.RamFs,
    sessions: std.AutoHashMapUnmanaged(u64, *ramfs.SessionState) = .empty,

    fn gpa(self: *RamFsInstance) std.mem.Allocator {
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
    const raw = host.alloc(host.ctx, @sizeOf(RamFsInstance), @alignOf(RamFsInstance)) orelse return null;
    const inst: *RamFsInstance = @ptrCast(@alignCast(raw));
    inst.host = host.*;
    inst.host_alloc = .{ .host = &inst.host };
    inst.fs = ramfs.RamFs.initFreestanding(inst.gpa(), .{});
    inst.sessions = .empty;
    const msg = "kmod://ramfs instance initialized";
    inst.host.log(inst.host.ctx, msg.ptr, msg.len);
    return inst;
}

fn destroyCb(raw: *anyopaque) callconv(.c) void {
    const inst: *RamFsInstance = @ptrCast(@alignCast(raw));
    const a = inst.gpa();
    var it = inst.sessions.iterator();
    while (it.next()) |kv| {
        inst.fs.deinitSession(kv.value_ptr.*);
        a.destroy(kv.value_ptr.*);
    }
    inst.sessions.deinit(a);
    inst.fs.deinit();
    const h = inst.host;
    h.free(h.ctx, inst, @sizeOf(RamFsInstance), @alignOf(RamFsInstance));
}

fn onSessionOpenCb(raw: *anyopaque, sid: u64, rights: u16, scope_ptr: [*]const u8, scope_len: usize) callconv(.c) void {
    const inst: *RamFsInstance = @ptrCast(@alignCast(raw));
    if (inst.sessions.get(sid) != null) return;
    const a = inst.gpa();
    const sess = a.create(ramfs.SessionState) catch return;
    inst.fs.initSession(sess);
    inst.fs.onAuthenticated(sess, makePrincipal(rights, scope_ptr[0..scope_len]));
    inst.sessions.put(a, sid, sess) catch {
        inst.fs.deinitSession(sess);
        a.destroy(sess);
    };
}

fn onSessionCloseCb(raw: *anyopaque, sid: u64) callconv(.c) void {
    const inst: *RamFsInstance = @ptrCast(@alignCast(raw));
    if (inst.sessions.fetchRemove(sid)) |kv| {
        inst.fs.deinitSession(kv.value);
        inst.gpa().destroy(kv.value);
    }
}

fn handleRequestCb(raw: *anyopaque, req: *const kmod.ReqContext, out_buf: [*]u8, out_cap: u32) callconv(.c) kmod.Reply {
    const inst: *RamFsInstance = @ptrCast(@alignCast(raw));
    const sess = inst.sessions.get(req.session_id) orelse blk: {
        onSessionOpenCb(raw, req.session_id, req.rights, req.scope, req.scope_len);
        break :blk inst.sessions.get(req.session_id) orelse return .{
            .status = @intFromEnum(wire.ErrorCode.resource_exhausted),
            .out_len = 0,
        };
    };
    const res = inst.fs.handle(sess, req.opcode, req.payload[0..req.payload_len], out_buf[0..out_cap]);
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
