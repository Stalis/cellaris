//! Cellaris Native Kernel Module ABI v1 (`cellaris_kmod_v1`) & Host Bridge.
//!
//! Zig `extern` mirror of `include/cellaris_kmod.h` plus the in-kernel bridge
//! connecting native modules (written in C, C++, Rust, or Zig) to:
//!   * `QuotaAllocator` (per-service memory budget & leak accounting)
//!   * `exec_host.Host` (strict capability-based access to bound `[[depends]]` ports)
//!   * `NativePort` / `NativeConsumerSession` (zero-copy `AsyncEndpoint` provider ports
//!     for `[[provides]]`, with safe lifecycle deactivation on service stop/restart)
const std = @import("std");
const pal = @import("../pal/pal.zig");
const wire = @import("../protocols/core/wire.zig");
const outcome_mod = @import("../protocols/core/outcome.zig");
const auth = @import("../protocols/core/auth.zig");
const exec_host = @import("../exec/host.zig");
const quota_mod = @import("quota.zig");

pub const abi_version: u32 = 1;
pub const entry_symbol_name = "cellaris_module_v1";
pub const elf_manifest_section = ".cellaris.manifest";

pub const HostApi = extern struct {
    ctx: ?*anyopaque,

    alloc: *const fn (?*anyopaque, usize, usize) callconv(.c) ?*anyopaque,
    free: *const fn (?*anyopaque, ?*anyopaque, usize, usize) callconv(.c) void,

    log: *const fn (?*anyopaque, [*]const u8, usize) callconv(.c) void,
    now_ms: *const fn (?*anyopaque) callconv(.c) u64,

    cap_count: *const fn (?*anyopaque) callconv(.c) i32,
    cap_info: *const fn (?*anyopaque, i32, *u16, *u16) callconv(.c) i32,
    cap_port: *const fn (?*anyopaque, i32, [*]u8, i32) callconv(.c) i32,

    submit: *const fn (?*anyopaque, i32, u16, [*]const u8, u32, *u64) callconv(.c) i32,
    poll: *const fn (?*anyopaque, i32, u64) callconv(.c) i32,
    try_wait: *const fn (?*anyopaque, i32, u64, [*]u8, u32, *u32, *u32) callconv(.c) i32,
    abandon: *const fn (?*anyopaque, i32, u64) callconv(.c) i32,
};

pub const ReqContext = extern struct {
    port_name: [*]const u8,
    port_name_len: usize,
    opcode: u16,
    rights: u16,
    scope: [*]const u8,
    scope_len: usize,
    session_id: u64,
    payload: [*]const u8,
    payload_len: u32,
};

pub const Reply = extern struct {
    status: i32,
    out_len: u32,
};

pub const ModuleDesc = extern struct {
    abi_version: u32,
    _reserved: u32 = 0,
    manifest_toml: [*]const u8,
    manifest_len: usize,

    create: *const fn (*const HostApi) callconv(.c) ?*anyopaque,
    destroy: *const fn (*anyopaque) callconv(.c) void,

    on_session_open: ?*const fn (*anyopaque, u64, u16, [*]const u8, usize) callconv(.c) void = null,
    on_session_close: ?*const fn (*anyopaque, u64) callconv(.c) void = null,

    handle_request: ?*const fn (*anyopaque, *const ReqContext, [*]u8, u32) callconv(.c) Reply = null,
    step: ?*const fn (*anyopaque) callconv(.c) i32 = null,

    pub fn manifestSlice(self: *const ModuleDesc) []const u8 {
        return self.manifest_toml[0..self.manifest_len];
    }
};

pub const ModuleEntryFn = *const fn () callconv(.c) *const ModuleDesc;

// -----------------------------------------------------------------------------
// NativeHostBridge: exposes CellarisHostApi backed by QuotaAllocator + Host
// -----------------------------------------------------------------------------

pub const NativeHostBridge = struct {
    quota: *quota_mod.QuotaAllocator,
    host_env: *exec_host.Host,
    clock: pal.Clock,
    log_sink: ?exec_host.LogSink,
    api: HostApi = undefined,

    pub fn init(
        self: *NativeHostBridge,
        quota: *quota_mod.QuotaAllocator,
        host_env: *exec_host.Host,
        clock: pal.Clock,
        log_sink: ?exec_host.LogSink,
    ) void {
        self.* = .{
            .quota = quota,
            .host_env = host_env,
            .clock = clock,
            .log_sink = log_sink,
        };
        self.api = .{
            .ctx = self,
            .alloc = allocCb,
            .free = freeCb,
            .log = logCb,
            .now_ms = nowMsCb,
            .cap_count = capCountCb,
            .cap_info = capInfoCb,
            .cap_port = capPortCb,
            .submit = submitCb,
            .poll = pollCb,
            .try_wait = tryWaitCb,
            .abandon = abandonCb,
        };
    }

    fn fromCtx(ctx: ?*anyopaque) *NativeHostBridge {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn alignmentFromBytes(align_bytes: usize) std.mem.Alignment {
        const eff = if (align_bytes == 0) 8 else align_bytes;
        if (!std.math.isPowerOfTwo(eff) or eff > 4096) return .@"8";
        return std.mem.Alignment.fromByteUnits(eff);
    }

    fn allocCb(ctx: ?*anyopaque, len: usize, align_bytes: usize) callconv(.c) ?*anyopaque {
        const self = fromCtx(ctx);
        if (len == 0) return null;
        const a = self.quota.allocator();
        const ptr = a.rawAlloc(len, alignmentFromBytes(align_bytes), @returnAddress()) orelse return null;
        return ptr;
    }

    fn freeCb(ctx: ?*anyopaque, ptr: ?*anyopaque, len: usize, align_bytes: usize) callconv(.c) void {
        const self = fromCtx(ctx);
        const p = ptr orelse return;
        if (len == 0) return;
        const a = self.quota.allocator();
        const bytes: [*]u8 = @ptrCast(p);
        a.rawFree(bytes[0..len], alignmentFromBytes(align_bytes), @returnAddress());
    }

    fn logCb(ctx: ?*anyopaque, ptr: [*]const u8, len: usize) callconv(.c) void {
        const self = fromCtx(ctx);
        if (self.log_sink) |sink| {
            sink.writeFn(sink.ctx, ptr[0..len]);
        }
    }

    fn nowMsCb(ctx: ?*anyopaque) callconv(.c) u64 {
        const self = fromCtx(ctx);
        return self.clock.nowMs();
    }

    fn capCountCb(ctx: ?*anyopaque) callconv(.c) i32 {
        const self = fromCtx(ctx);
        return self.host_env.capCount();
    }

    fn capInfoCb(ctx: ?*anyopaque, cap_id: i32, out_iface: *u16, out_ver: *u16) callconv(.c) i32 {
        const self = fromCtx(ctx);
        var buf: [8]u8 = undefined;
        const rc = self.host_env.capInfo(&buf, cap_id, 0);
        if (rc != 0) return rc;
        out_iface.* = std.mem.readInt(u16, buf[0..2], .little);
        out_ver.* = std.mem.readInt(u16, buf[2..4], .little);
        return 0;
    }

    fn capPortCb(ctx: ?*anyopaque, cap_id: i32, out_buf: [*]u8, out_cap: i32) callconv(.c) i32 {
        const self = fromCtx(ctx);
        if (out_cap < 0) return @intFromEnum(exec_host.AbiStatus.invalid_memory);
        return self.host_env.capPort(out_buf[0..@intCast(out_cap)], cap_id, 0, out_cap);
    }

    fn submitCb(
        ctx: ?*anyopaque,
        cap_id: i32,
        opcode: u16,
        req_ptr: [*]const u8,
        req_len: u32,
        out_op_id: *u64,
    ) callconv(.c) i32 {
        const self = fromCtx(ctx);
        return self.host_env.submitDirect(cap_id, opcode, req_ptr[0..req_len], out_op_id);
    }

    fn pollCb(ctx: ?*anyopaque, cap_id: i32, op_id: u64) callconv(.c) i32 {
        const self = fromCtx(ctx);
        return self.host_env.poll(cap_id, @bitCast(op_id));
    }

    fn tryWaitCb(
        ctx: ?*anyopaque,
        cap_id: i32,
        op_id: u64,
        out_buf: [*]u8,
        out_cap: u32,
        out_kind: *u32,
        out_val: *u32,
    ) callconv(.c) i32 {
        const self = fromCtx(ctx);
        return self.host_env.tryWaitDirect(cap_id, op_id, out_buf[0..out_cap], out_kind, out_val);
    }

    fn abandonCb(ctx: ?*anyopaque, cap_id: i32, op_id: u64) callconv(.c) i32 {
        const self = fromCtx(ctx);
        return self.host_env.abandon(cap_id, @bitCast(op_id));
    }
};

// -----------------------------------------------------------------------------
// NativePort & NativeConsumerSession: zero-copy provider port for native kmods
// -----------------------------------------------------------------------------

const PendingSlot = struct {
    used: bool = false,
    id: wire.OperationId = 0,
    reported: bool = false,
    done_seq: u64 = 0,
    kind: exec_host.OutcomeKind = .completed,
    error_code: wire.ErrorCode = .internal_error,
    payload: []u8 = &.{},
};

pub const NativePort = struct {
    gpa: std.mem.Allocator,
    mutex: pal.Mutex = .init,
    port_name: []u8,
    interface: wire.InterfaceId,
    interface_version: u16,
    provided_rights: auth.Rights,

    active: bool = false,
    desc: ?*const ModuleDesc = null,
    instance: ?*anyopaque = null,
    next_session_id: u64 = 1,

    pub fn init(
        gpa: std.mem.Allocator,
        port_name: []const u8,
        interface: wire.InterfaceId,
        interface_version: u16,
        provided_rights: auth.Rights,
    ) !*NativePort {
        const np = try gpa.create(NativePort);
        errdefer gpa.destroy(np);
        const pcopy = try gpa.dupe(u8, port_name);
        np.* = .{
            .gpa = gpa,
            .port_name = pcopy,
            .interface = interface,
            .interface_version = interface_version,
            .provided_rights = provided_rights,
        };
        return np;
    }

    pub fn deinit(self: *NativePort) void {
        self.deactivate();
        self.gpa.free(self.port_name);
        self.gpa.destroy(self);
    }

    pub fn activate(self: *NativePort, desc: *const ModuleDesc, instance: *anyopaque) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.desc = desc;
        self.instance = instance;
        self.active = true;
    }

    pub fn deactivate(self: *NativePort) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.active = false;
        self.desc = null;
        self.instance = null;
    }

    pub fn isActive(self: *NativePort) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.active;
    }

    pub fn openConsumerSession(self: *NativePort, gpa: std.mem.Allocator, principal: auth.Principal) !*NativeConsumerSession {
        self.mutex.lock();
        const sid = self.next_session_id;
        self.next_session_id += 1;
        const active_desc = if (self.active) self.desc else null;
        const active_inst = if (self.active) self.instance else null;
        self.mutex.unlock();

        const cs = try gpa.create(NativeConsumerSession);
        errdefer gpa.destroy(cs);
        const slots = try gpa.alloc(PendingSlot, 32);
        errdefer gpa.free(slots);
        @memset(slots, .{});
        const scratch = try gpa.alloc(u8, wire.max_payload_len);
        errdefer gpa.free(scratch);

        cs.* = .{
            .gpa = gpa,
            .port = self,
            .principal = principal,
            .session_id = sid,
            .slots = slots,
            .scratch = scratch,
        };

        if (active_desc) |d| {
            if (d.on_session_open) |open_fn| {
                const eff = auth.Rights.intersect(principal.rights, self.provided_rights);
                const sc = principal.scope();
                open_fn(active_inst.?, sid, eff.toInt(), sc.ptr, sc.len);
                cs.opened_on_inst = active_inst;
            }
        }
        return cs;
    }
};

pub const NativeConsumerSession = struct {
    gpa: std.mem.Allocator,
    port: *NativePort,
    principal: auth.Principal,
    session_id: u64,
    opened_on_inst: ?*anyopaque = null,
    slots: []PendingSlot,
    scratch: []u8,
    next_seq: u64 = 1,
    done_counter: u64 = 0,

    pub fn deinit(self: *NativeConsumerSession) void {
        self.port.mutex.lock();
        const active_desc = if (self.port.active) self.port.desc else null;
        const active_inst = if (self.port.active) self.port.instance else null;
        self.port.mutex.unlock();

        if (active_desc) |d| {
            if (self.opened_on_inst != null and self.opened_on_inst == active_inst) {
                if (d.on_session_close) |close_fn| {
                    close_fn(active_inst.?, self.session_id);
                }
            }
        }

        for (self.slots) |*s| {
            if (s.payload.len > 0) self.gpa.free(s.payload);
        }
        self.gpa.free(self.slots);
        self.gpa.free(self.scratch);
        self.gpa.destroy(self);
    }

    pub fn asyncEndpoint(self: *NativeConsumerSession) exec_host.AsyncEndpoint {
        return .{
            .ctx = self,
            .gpa = self.gpa,
            .submitFn = submitCb,
            .pollFn = pollCb,
            .tryWaitFn = tryWaitCb,
            .tryWaitAnyFn = tryWaitAnyCb,
            .abandonFn = abandonCb,
        };
    }

    fn lookup(self: *NativeConsumerSession, id: wire.OperationId) ?*PendingSlot {
        const idx: usize = @intCast(id & 0xffff);
        if (idx >= self.slots.len) return null;
        const s = &self.slots[idx];
        if (!s.used or s.id != id) return null;
        return s;
    }

    fn submitCb(ctx: *anyopaque, opcode: u16, payload: []const u8) outcome_mod.SubmitError!wire.OperationId {
        const self: *NativeConsumerSession = @ptrCast(@alignCast(ctx));
        if (payload.len > wire.max_payload_len) return error.PayloadTooLarge;

        const idx = for (self.slots, 0..) |s, i| {
            if (!s.used) break i;
        } else return error.TooManyOutstanding;

        const id: wire.OperationId = (self.next_seq << 16) | idx;
        self.next_seq += 1;

        self.port.mutex.lock();
        const is_active = self.port.active;
        const desc = self.port.desc;
        const inst = self.port.instance;
        self.port.mutex.unlock();

        if (!is_active or desc == null or inst == null or desc.?.handle_request == null) {
            self.done_counter += 1;
            self.slots[idx] = .{
                .used = true,
                .id = id,
                .done_seq = self.done_counter,
                .kind = .failed,
                .error_code = .unavailable,
            };
            return id;
        }

        // Lazy session open if provider started/restarted after consumer attached
        if (self.opened_on_inst != inst) {
            if (desc.?.on_session_open) |open_fn| {
                const eff = auth.Rights.intersect(self.principal.rights, self.port.provided_rights);
                const sc = self.principal.scope();
                open_fn(inst.?, self.session_id, eff.toInt(), sc.ptr, sc.len);
            }
            self.opened_on_inst = inst;
        }

        const eff = auth.Rights.intersect(self.principal.rights, self.port.provided_rights);
        const sc = self.principal.scope();
        const req_ctx: ReqContext = .{
            .port_name = self.port.port_name.ptr,
            .port_name_len = self.port.port_name.len,
            .opcode = opcode,
            .rights = eff.toInt(),
            .scope = sc.ptr,
            .scope_len = sc.len,
            .session_id = self.session_id,
            .payload = payload.ptr,
            .payload_len = @intCast(payload.len),
        };

        const reply = desc.?.handle_request.?(inst.?, &req_ctx, self.scratch.ptr, @intCast(self.scratch.len));
        self.done_counter += 1;

        if (reply.status == 0) {
            const n: usize = @min(@as(usize, reply.out_len), self.scratch.len);
            const owned: []u8 = if (n > 0)
                self.gpa.dupe(u8, self.scratch[0..n]) catch {
                    self.slots[idx] = .{
                        .used = true,
                        .id = id,
                        .done_seq = self.done_counter,
                        .kind = .failed,
                        .error_code = .resource_exhausted,
                    };
                    return id;
                }
            else
                &.{};
            self.slots[idx] = .{
                .used = true,
                .id = id,
                .done_seq = self.done_counter,
                .kind = .completed,
                .payload = owned,
            };
        } else {
            const code: wire.ErrorCode = if (reply.status > 0 and reply.status <= std.math.maxInt(u16))
                @enumFromInt(@as(u16, @intCast(reply.status)))
            else
                .internal_error;
            self.slots[idx] = .{
                .used = true,
                .id = id,
                .done_seq = self.done_counter,
                .kind = .failed,
                .error_code = code,
            };
        }
        return id;
    }

    fn pollCb(ctx: *anyopaque, id: wire.OperationId) ?exec_host.PollState {
        const self: *NativeConsumerSession = @ptrCast(@alignCast(ctx));
        const s = self.lookup(id) orelse return null;
        return switch (s.kind) {
            .completed => .completed,
            .failed => .failed,
            .outcome_unknown => .outcome_unknown,
        };
    }

    fn tryWaitCb(ctx: *anyopaque, id: wire.OperationId) exec_host.TryWaitResult {
        const self: *NativeConsumerSession = @ptrCast(@alignCast(ctx));
        const s = self.lookup(id) orelse return .{ .err = .unknown_operation };
        const out: outcome_mod.Outcome = switch (s.kind) {
            .completed => .{ .completed = .{ .payload = s.payload } },
            .failed => .{ .failed = .{ .code = s.error_code, .accepted = true } },
            .outcome_unknown => .outcome_unknown,
        };
        s.payload = &.{};
        s.* = .{};
        return .{ .ready = out };
    }

    fn tryWaitAnyCb(ctx: *anyopaque) exec_host.TryWaitAnyResult {
        const self: *NativeConsumerSession = @ptrCast(@alignCast(ctx));
        var best: ?*PendingSlot = null;
        for (self.slots) |*s| {
            if (!s.used or s.reported) continue;
            if (best == null or s.done_seq < best.?.done_seq) best = s;
        }
        if (best) |s| {
            s.reported = true;
            return .{ .ready = s.id };
        }
        return .{ .err = .no_operations };
    }

    fn abandonCb(ctx: *anyopaque, id: wire.OperationId) void {
        const self: *NativeConsumerSession = @ptrCast(@alignCast(ctx));
        const s = self.lookup(id) orelse return;
        if (s.payload.len > 0) self.gpa.free(s.payload);
        s.* = .{};
    }
};
