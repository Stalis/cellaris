//! Cellaris Kernel Core — Unified Service & Process Manager (Freestanding-Ready).
//!
//! There is NO separate initd/systemd in Cellaris: the kernel itself owns the
//! service registry, capability minting, per-service memory quotas, built-in
//! system facilities (UFSI, UCI, UNI, UPI, UConI), and the single-loop
//! cooperative + fuel-preemptive execution of every Wasm service.
//!
//! Every process IS a service:
//!   * `.kernel`  — built-in kernel facility (IDs 1..5: UFSI, UCI, UNI, UPI, UConI)
//!   * `.oneshot` — runs a verified Wasm module to completion and exits
//!   * `.daemon`  — long-lived Wasm service with unlimited fuel & optional
//!                  restart supervision (`never`, `on_failure`, `always`)
//!
//! Execution model:
//!   * `Kernel.step()` executes one round-robin pass across all active services
//!     (1 fuel quantum per runnable service), requiring ZERO OS threads and
//!     ZERO assembly context switching on bare-metal targets.
//!   * `Kernel.waitService(id)` drives `step()` until `id` terminates (using
//!     `pal.Clock.idleWait` when all services are parked).
//!   * On hosted OS builds, `startBackgroundPump(io)` optionally runs `step()`
//!     on a single helper task when external caller threads perform blocking
//!     TCP requests against kernel-managed services.
const std = @import("std");
const pal = @import("../pal/pal.zig");
const wire = @import("../protocols/core/wire.zig");
const outcome_mod = @import("../protocols/core/outcome.zig");
const auth = @import("../protocols/core/auth.zig");
const ufsi = @import("../protocols/ufsi/v1.zig");
const uti = @import("../protocols/uti/v1.zig");
const uni = @import("../protocols/uni/v1.zig");
const uci = @import("../protocols/uci/v1.zig");
const upi = @import("../protocols/upi/v1.zig");
const uconi = @import("../protocols/uconi/v1.zig");
const usvc = @import("../protocols/usvc/v1.zig");
const manifest_mod = @import("../protocols/core/manifest.zig");
const ramfs = @import("../services/ramfs/ramfs.zig");
const ramfs_kmod = @import("../services/ramfs/ramfs_kmod.zig");
const kvconfig = @import("../services/kvconfig/kvconfig.zig");
const kvconfig_kmod = @import("../services/kvconfig/kvconfig_kmod.zig");
const netd = if (pal.has_host_net) @import("../services/netd/netd.zig") else struct {};
const uconi_srv = @import("../services/uconi/uconi.zig");
const exec_host = @import("../exec/host.zig");
const scheduler = @import("../exec/scheduler.zig");
const wasm_mod = @import("../exec/wasm/module.zig");
const wasm_vm = @import("../exec/wasm/vm.zig");
const quota_mod = @import("quota.zig");
const channel_mod = @import("channel.zig");
const kmod_abi = @import("kmod_abi.zig");
const dyn_loader = @import("dyn_loader.zig");

extern fn cellaris_static_c_memfs_v1() callconv(.c) *const kmod_abi.ModuleDesc;

pub const KernelOptions = struct {
    /// Master HMAC secret for internal kernel capability minting.
    cluster_secret: []const u8 = "cellaris-kernel-master-secret",
    default_quantum: u64 = 4096,
    default_oneshot_fuel: u64 = 50_000_000,
    /// Per-service memory quota (UMI foundation) enforced via `QuotaAllocator`.
    default_service_mem_limit: usize = 4 * 1024 * 1024,
    default_max_memory_pages: u32 = 48,
    max_services: usize = 256,
    max_restarts: u32 = 3,
    max_log_bytes: usize = 64 * 1024,
    virtual_clock: bool = true,
    /// Optional platform clock (defaults to `pal.HostClock` on host, `pal.noopClock()` on freestanding).
    clock: ?pal.Clock = null,
    /// Optional console service backing `InterfaceId.uconi`.
    console: ?*uconi_srv.ConsoleService = null,
    /// Allow dynamically loading `.cmod` native kernel modules from UFSI.
    allow_dynamic_native_modules: bool = true,
};

pub const StepStatus = enum {
    /// At least one service progressed (loaded, ran a quantum, or transitioned state).
    progressed,
    /// Active user services exist, but all are currently parked waiting on timers or I/O.
    idle,
    /// No active non-kernel services remain.
    no_active_services,
};

const OwnedGrant = struct {
    interface: wire.InterfaceId,
    interface_version: u16,
    rights: auth.Rights,
    scope: []u8,
    port: []u8,
    target: []u8,
};

const LocalFsCtx = struct {
    fs: *ramfs.RamFs,
    session: ramfs.SessionState = undefined,

    fn dispatch(ptr: *anyopaque, op: u16, payload: []const u8, out: []u8) wire.DispatchResult {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        return self.fs.handle(&self.session, op, payload, out);
    }
};

const FsBinding = struct {
    ctx: LocalFsCtx,
    ep: exec_host.LocalEndpoint,
};

const LocalKvCtx = struct {
    store: *kvconfig.KvConfig,
    session: kvconfig.SessionState = undefined,

    fn dispatch(ptr: *anyopaque, op: u16, payload: []const u8, out: []u8) wire.DispatchResult {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        return self.store.handle(&self.session, op, payload, out);
    }
};

const KvBinding = struct {
    ctx: LocalKvCtx,
    ep: exec_host.LocalEndpoint,
};

const NativeModuleBacking = union(enum) {
    static,
    dynamic: dyn_loader.DynamicHandle,
};

const LoadedNativeModule = struct {
    name: []u8,
    source_path: []u8,
    desc: *const kmod_abi.ModuleDesc,
    manifest: manifest_mod.Manifest,
    backing: NativeModuleBacking,
    refcount: usize = 0,

    fn deinit(self: *LoadedNativeModule, kern: *Kernel) void {
        switch (self.backing) {
            .static => {},
            .dynamic => |*dh| dh.unload(kern.gpa, kern.host_io),
        }
        kern.gpa.free(self.name);
        kern.gpa.free(self.source_path);
        kern.gpa.destroy(self);
    }
};

const ProviderTarget = union(enum) {
    builtin_ramfs: *ramfs.RamFs,
    builtin_kv: void,
    builtin_net: void,
    builtin_upi: void,
    builtin_uconi: void,
    wasm_channel: *channel_mod.ProviderChannel,
    native_port: *kmod_abi.NativePort,
};

const ProviderEntry = struct {
    interface: wire.InterfaceId,
    interface_version: u16,
    provider_name: []u8,
    port_name: []u8,
    rights: auth.Rights,
    target: ProviderTarget,

    fn deinit(self: *ProviderEntry, gpa: std.mem.Allocator) void {
        switch (self.target) {
            .wasm_channel => |ch| ch.deinit(),
            .native_port => |np| np.deinit(),
            else => {},
        }
        gpa.free(self.provider_name);
        gpa.free(self.port_name);
        gpa.destroy(self);
    }
};

const PortBinding = struct {
    port_name: []u8,
    target_uri: []u8,
    scope: []u8,
    rights_override: ?auth.Rights = null,

    fn deinit(self: *PortBinding, gpa: std.mem.Allocator) void {
        gpa.free(self.port_name);
        gpa.free(self.target_uri);
        gpa.free(self.scope);
    }
};

const RegisteredService = struct {
    name: []u8,
    module_path: []u8,
    is_native: bool = false,
    kind: upi.ServiceKind,
    restart_policy: upi.RestartPolicy,
    manifest: ?manifest_mod.Manifest = null,
    bindings: std.ArrayListUnmanaged(PortBinding) = .empty,

    fn deinit(self: *RegisteredService, gpa: std.mem.Allocator) void {
        for (self.bindings.items) |*b| b.deinit(gpa);
        self.bindings.deinit(gpa);
        gpa.free(self.name);
        gpa.free(self.module_path);
        gpa.destroy(self);
    }

    fn findBinding(self: *RegisteredService, port_name: []const u8) ?*PortBinding {
        for (self.bindings.items) |*b| {
            if (std.mem.eql(u8, b.port_name, port_name)) return b;
        }
        return null;
    }

    fn findBindingConst(self: *const RegisteredService, port_name: []const u8) ?*const PortBinding {
        for (self.bindings.items) |*b| {
            if (std.mem.eql(u8, b.port_name, port_name)) return b;
        }
        return null;
    }
};

/// Live execution state for a single running Wasm or Native service attempt.
/// Heap-allocated so internal pointers (`&quota`, `&host_env`, bindings, `&mod`, `&inst`, `&native_bridge`) stay stable.
const ServiceRuntime = struct {
    quota: quota_mod.QuotaAllocator,
    is_native: bool = false,
    has_mod: bool = false,
    mod: wasm_mod.Module = undefined,
    has_host: bool = false,
    host_env: exec_host.Host = undefined,

    fs_bindings: std.ArrayListUnmanaged(*FsBinding) = .empty,
    kv_bindings: std.ArrayListUnmanaged(*KvBinding) = .empty,
    net_bindings: if (pal.has_host_net) std.ArrayListUnmanaged(*netd.NetService) else void = if (pal.has_host_net) .empty else {},
    consumer_sessions: std.ArrayListUnmanaged(*channel_mod.ConsumerSession) = .empty,
    native_consumer_sessions: std.ArrayListUnmanaged(*kmod_abi.NativeConsumerSession) = .empty,
    provided_channels: std.ArrayListUnmanaged(*channel_mod.ProviderChannel) = .empty,
    provided_native_ports: std.ArrayListUnmanaged(*kmod_abi.NativePort) = .empty,
    upi_sess: ?*UpiSession = null,
    con_sess: ?*uconi_srv.ConsoleSession = null,

    // Native kernel module execution state
    native_mod: ?*LoadedNativeModule = null,
    native_bridge: kmod_abi.NativeHostBridge = undefined,
    native_instance: ?*anyopaque = null,

    has_inst: bool = false,
    inst: wasm_vm.Instance = undefined,
    sched: ?*scheduler.Scheduler = null,

    fn deinit(rt: *ServiceRuntime, kern: *Kernel) void {
        // Deactivate any provided IPC/native ports first so consumers fail cleanly.
        for (rt.provided_channels.items) |ch| ch.deactivate();
        rt.provided_channels.deinit(kern.gpa);
        for (rt.provided_native_ports.items) |np| np.deactivate();
        rt.provided_native_ports.deinit(kern.gpa);

        // Destroy native module instance BEFORE tearing down host_env / quota.
        if (rt.native_instance) |inst| {
            if (rt.native_mod) |nm| {
                nm.desc.destroy(inst);
            }
            rt.native_instance = null;
        }
        if (rt.native_mod) |nm| {
            kern.mutex.lock();
            if (nm.refcount > 0) nm.refcount -= 1;
            kern.mutex.unlock();
            rt.native_mod = null;
        }

        if (rt.sched) |s| s.deinit();
        if (rt.has_inst) rt.inst.deinit();
        if (rt.con_sess) |cs| cs.deinit();
        if (rt.upi_sess) |us| us.deinit();
        for (rt.native_consumer_sessions.items) |ncs| ncs.deinit();
        rt.native_consumer_sessions.deinit(kern.gpa);
        for (rt.consumer_sessions.items) |cs| cs.deinit();
        rt.consumer_sessions.deinit(kern.gpa);
        if (comptime pal.has_host_net) {
            for (rt.net_bindings.items) |ns| ns.deinit();
            rt.net_bindings.deinit(kern.gpa);
        }
        for (rt.kv_bindings.items) |kb| {
            kb.ep.deinit();
            kern.kv.deinitSession(&kb.ctx.session);
            kern.gpa.destroy(kb);
        }
        rt.kv_bindings.deinit(kern.gpa);
        for (rt.fs_bindings.items) |fb| {
            fb.ep.deinit();
            fb.ctx.fs.deinitSession(&fb.ctx.session);
            kern.gpa.destroy(fb);
        }
        rt.fs_bindings.deinit(kern.gpa);
        if (rt.has_host) rt.host_env.deinit();
        if (rt.has_mod) rt.mod.deinit();
        kern.gpa.destroy(rt);
    }
};

pub const ServiceRecord = struct {
    id: upi.ServiceId,
    kind: upi.ServiceKind,
    restart_policy: upi.RestartPolicy,
    fuel: ?u64,
    name: []u8,
    module_path: []u8,
    grants: []OwnedGrant,

    state: upi.ServiceState = .starting,
    exit_code: i32 = 0,
    goroutines: u32 = 0,
    instructions: u64 = 0,
    restarts: u32 = 0,
    peak_mem_bytes: usize = 0,

    stop_requested: std.atomic.Value(bool) = .init(false),
    restart_requested: std.atomic.Value(bool) = .init(false),
    bound_port: std.atomic.Value(u16) = .init(0),
    runtime: ?*ServiceRuntime = null,

    gpa: std.mem.Allocator,
    max_log_bytes: usize,
    log_mutex: pal.Mutex = .init,
    log_buf: std.ArrayListUnmanaged(u8) = .empty,

    fn deinit(self: *ServiceRecord, kern: *Kernel) void {
        if (self.runtime) |rt| {
            rt.deinit(kern);
            self.runtime = null;
        }
        self.gpa.free(self.name);
        self.gpa.free(self.module_path);
        for (self.grants) |g| {
            self.gpa.free(g.scope);
            self.gpa.free(g.port);
            self.gpa.free(g.target);
        }
        self.gpa.free(self.grants);
        self.log_buf.deinit(self.gpa);
        self.gpa.destroy(self);
    }

    fn appendLog(ctx: *anyopaque, msg: []const u8) void {
        const self: *ServiceRecord = @ptrCast(@alignCast(ctx));
        self.log_mutex.lock();
        defer self.log_mutex.unlock();
        if (self.log_buf.items.len + msg.len + 1 <= self.max_log_bytes) {
            self.log_buf.appendSlice(self.gpa, msg) catch {};
            self.log_buf.append(self.gpa, '\n') catch {};
        }
    }

    fn logLine(self: *ServiceRecord, msg: []const u8) void {
        appendLog(self, msg);
    }
};

const UpiOpState = enum { free, pending_wait, completed, failed, abandoned };

const UpiOpSlot = struct {
    state: UpiOpState = .free,
    id: wire.OperationId = 0,
    reported: bool = false,
    done_seq: u64 = 0,
    code: wire.ErrorCode = .internal_error,
    payload: []u8 = &.{},
    wait_service_id: upi.ServiceId = 0,
};

/// Per-caller authorized UPI v1 endpoint backed by the `Kernel`.
pub const UpiSession = struct {
    kernel: *Kernel,
    gpa: std.mem.Allocator,
    principal: auth.Principal,
    mutex: pal.Mutex = .init,
    ops: []UpiOpSlot,
    /// Heap-allocated scratch buffer for `LIST`/`LOGS` responses (avoids 64 KiB on stack).
    scratch: []u8,
    next_seq: u64 = 1,
    done_counter: u64 = 0,

    pub fn deinit(self: *UpiSession) void {
        for (self.ops) |*op| {
            if (op.payload.len > 0) self.gpa.free(op.payload);
        }
        self.gpa.free(self.ops);
        self.gpa.free(self.scratch);
        self.gpa.destroy(self);
    }

    pub fn asyncEndpoint(self: *UpiSession) exec_host.AsyncEndpoint {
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

    fn submitCb(ctx: *anyopaque, opcode: u16, payload: []const u8) outcome_mod.SubmitError!wire.OperationId {
        const self: *UpiSession = @ptrCast(@alignCast(ctx));
        return self.handleSubmit(opcode, payload);
    }

    fn pollCb(ctx: *anyopaque, id: wire.OperationId) ?exec_host.PollState {
        const self: *UpiSession = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        const slot = self.lookupOpLocked(id) orelse return null;
        if (slot.state == .pending_wait) {
            if (self.kernel.pollWaitResult(slot.wait_service_id)) |_| {
                return .completed;
            }
            return .accepted;
        }
        return switch (slot.state) {
            .free => null,
            .pending_wait => .accepted,
            .completed => .completed,
            .failed => .failed,
            .abandoned => .cancelled,
        };
    }

    fn tryWaitCb(ctx: *anyopaque, id: wire.OperationId) exec_host.TryWaitResult {
        const self: *UpiSession = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        const slot = self.lookupOpLocked(id) orelse return .{ .err = .unknown_operation };
        if (slot.state == .pending_wait) {
            const wres = self.kernel.pollWaitResult(slot.wait_service_id) orelse return .pending;
            var enc_buf: [32]u8 = undefined;
            const enc = upi.encodeResult(.{ .wait = wres }, &enc_buf) catch unreachable;
            const owned = self.gpa.dupe(u8, enc) catch return .{ .err = .internal_error };
            slot.* = .{};
            return .{ .ready = .{ .completed = .{ .payload = owned } } };
        }
        switch (slot.state) {
            .completed => {
                const out: outcome_mod.Outcome = .{ .completed = .{ .payload = slot.payload } };
                slot.payload = &.{};
                slot.* = .{};
                return .{ .ready = out };
            },
            .failed => {
                const out: outcome_mod.Outcome = .{ .failed = .{ .code = slot.code, .accepted = true } };
                slot.* = .{};
                return .{ .ready = out };
            },
            else => return .{ .err = .unknown_operation },
        }
    }

    fn tryWaitAnyCb(ctx: *anyopaque) exec_host.TryWaitAnyResult {
        const self: *UpiSession = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        var best: ?*UpiOpSlot = null;
        var any_live = false;
        for (self.ops) |*s| {
            if (s.state == .free or s.state == .abandoned or s.reported) continue;
            any_live = true;
            if (s.state == .pending_wait) {
                if (self.kernel.pollWaitResult(s.wait_service_id)) |wres| {
                    var enc_buf: [32]u8 = undefined;
                    const enc = upi.encodeResult(.{ .wait = wres }, &enc_buf) catch unreachable;
                    self.completeOpLocked(s, enc);
                }
            }
            if ((s.state == .completed or s.state == .failed) and (best == null or s.done_seq < best.?.done_seq)) {
                best = s;
            }
        }
        if (best) |s| {
            s.reported = true;
            return .{ .ready = s.id };
        }
        return if (any_live) .pending else .{ .err = .no_operations };
    }

    fn abandonCb(ctx: *anyopaque, id: wire.OperationId) void {
        const self: *UpiSession = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        const slot = self.lookupOpLocked(id) orelse return;
        if (slot.payload.len > 0) self.gpa.free(slot.payload);
        slot.* = .{};
    }

    fn allocOpLocked(self: *UpiSession) outcome_mod.SubmitError!*UpiOpSlot {
        const idx = for (self.ops, 0..) |s, i| {
            if (s.state == .free) break i;
        } else return error.TooManyOutstanding;
        const id: wire.OperationId = (self.next_seq << 16) | idx;
        self.next_seq += 1;
        self.ops[idx] = .{ .state = .pending_wait, .id = id };
        return &self.ops[idx];
    }

    fn lookupOpLocked(self: *UpiSession, id: wire.OperationId) ?*UpiOpSlot {
        const idx: usize = @intCast(id & 0xffff);
        if (idx >= self.ops.len) return null;
        const s = &self.ops[idx];
        if (s.state == .free or s.id != id) return null;
        return s;
    }

    fn completeOpLocked(self: *UpiSession, slot: *UpiOpSlot, payload: []const u8) void {
        const owned: []u8 = if (payload.len > 0)
            self.gpa.dupe(u8, payload) catch {
                self.failOpLocked(slot, .resource_exhausted);
                return;
            }
        else
            &.{};
        self.done_counter += 1;
        slot.payload = owned;
        slot.state = .completed;
        slot.done_seq = self.done_counter;
    }

    fn failOpLocked(self: *UpiSession, slot: *UpiOpSlot, code: wire.ErrorCode) void {
        self.done_counter += 1;
        slot.code = code;
        slot.state = .failed;
        slot.done_seq = self.done_counter;
    }

    fn handleSubmit(self: *UpiSession, opcode: u16, payload: []const u8) outcome_mod.SubmitError!wire.OperationId {
        if (payload.len > wire.max_payload_len) return error.PayloadTooLarge;
        self.mutex.lock();
        defer self.mutex.unlock();

        const slot = try self.allocOpLocked();
        const op_id = slot.id;

        const req = upi.decodeRequest(opcode, payload) catch |err| {
            self.failOpLocked(slot, upi.errorCode(err));
            return op_id;
        };

        switch (req) {
            .spawn => |r| {
                if (!self.principal.hasRight(.write)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                const sid = self.kernel.spawnService(.{
                    .kind = r.kind,
                    .restart_policy = r.restart_policy,
                    .fuel = r.fuel,
                    .name = r.name,
                    .module_path = r.module_path,
                    .grants = r.grants(),
                }) catch |err| {
                    self.failOpLocked(slot, switch (err) {
                        error.ResourceExhausted, error.OutOfMemory => .resource_exhausted,
                        error.InvalidArgument => .invalid_argument,
                    });
                    return op_id;
                };
                var enc_buf: [16]u8 = undefined;
                const enc = upi.encodeResult(.{ .spawn = sid }, &enc_buf) catch unreachable;
                self.completeOpLocked(slot, enc);
            },
            .list => {
                if (!self.principal.hasRight(.list) and !self.principal.hasRight(.read)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                const bytes = self.kernel.encodeServiceList(self.scratch) catch {
                    self.failOpLocked(slot, .resource_exhausted);
                    return op_id;
                };
                self.completeOpLocked(slot, bytes);
            },
            .info => |r| {
                if (!self.principal.hasRight(.read)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                const bytes = self.kernel.encodeServiceInfo(r.id, self.scratch) catch |err| {
                    self.failOpLocked(slot, if (err == error.NotFound) .not_found else .internal_error);
                    return op_id;
                };
                self.completeOpLocked(slot, bytes);
            },
            .wait => |r| {
                if (!self.principal.hasRight(.read)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                if (!self.kernel.serviceExists(r.id)) {
                    self.failOpLocked(slot, .not_found);
                    return op_id;
                }
                if (self.kernel.pollWaitResult(r.id)) |wres| {
                    var enc_buf: [32]u8 = undefined;
                    const enc = upi.encodeResult(.{ .wait = wres }, &enc_buf) catch unreachable;
                    self.completeOpLocked(slot, enc);
                } else {
                    slot.state = .pending_wait;
                    slot.wait_service_id = r.id;
                }
            },
            .stop => |r| {
                if (!self.principal.hasRight(.delete)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                self.kernel.stopService(r.id) catch |err| {
                    self.failOpLocked(slot, switch (err) {
                        error.NotFound => .not_found,
                        error.PermissionDenied => .permission_denied,
                    });
                    return op_id;
                };
                self.completeOpLocked(slot, &.{});
            },
            .logs => |r| {
                if (!self.principal.hasRight(.read)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                const bytes = self.kernel.encodeServiceLogs(r.id, r.offset, r.max_len, self.scratch) catch |err| {
                    self.failOpLocked(slot, if (err == error.NotFound) .not_found else .internal_error);
                    return op_id;
                };
                self.completeOpLocked(slot, bytes);
            },
            .restart => |r| {
                if (!self.principal.hasRight(.write)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                self.kernel.restartService(r.id) catch |err| {
                    self.failOpLocked(slot, switch (err) {
                        error.NotFound => .not_found,
                        error.PermissionDenied => .permission_denied,
                    });
                    return op_id;
                };
                self.completeOpLocked(slot, &.{});
            },
            .register => |r| {
                if (!self.principal.hasRight(.write)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                var txt_buf: [4096]u8 = undefined;
                const summary = self.kernel.registerService(r, &txt_buf) catch |err| {
                    self.failOpLocked(slot, mapRegErr(err));
                    return op_id;
                };
                const enc = upi.encodeResult(.{ .register = summary }, self.scratch) catch {
                    self.failOpLocked(slot, .resource_exhausted);
                    return op_id;
                };
                self.completeOpLocked(slot, enc);
            },
            .inspect => |r| {
                if (!self.principal.hasRight(.read) and !self.principal.hasRight(.list)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                var txt_buf: [4096]u8 = undefined;
                const summary = self.kernel.formatInspect(r.target, &txt_buf) catch |err| {
                    self.failOpLocked(slot, if (err == error.NotFound) .not_found else .invalid_argument);
                    return op_id;
                };
                const enc = upi.encodeResult(.{ .inspect = summary }, self.scratch) catch {
                    self.failOpLocked(slot, .resource_exhausted);
                    return op_id;
                };
                self.completeOpLocked(slot, enc);
            },
            .bind => |r| {
                if (!self.principal.hasRight(.write)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                var txt_buf: [1024]u8 = undefined;
                const summary = self.kernel.bindPort(r, &txt_buf) catch |err| {
                    self.failOpLocked(slot, mapRegErr(err));
                    return op_id;
                };
                const enc = upi.encodeResult(.{ .bind = summary }, self.scratch) catch {
                    self.failOpLocked(slot, .resource_exhausted);
                    return op_id;
                };
                self.completeOpLocked(slot, enc);
            },
            .unbind => |r| {
                if (!self.principal.hasRight(.write)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                self.kernel.unbindPort(r.service_name, r.port_name) catch |err| {
                    self.failOpLocked(slot, if (err == error.NotFound) .not_found else .invalid_argument);
                    return op_id;
                };
                self.completeOpLocked(slot, &.{});
            },
            .providers => {
                if (!self.principal.hasRight(.list) and !self.principal.hasRight(.read)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                var txt_buf: [4096]u8 = undefined;
                const summary = self.kernel.formatProviders(&txt_buf) catch {
                    self.failOpLocked(slot, .resource_exhausted);
                    return op_id;
                };
                const enc = upi.encodeResult(.{ .providers = summary }, self.scratch) catch {
                    self.failOpLocked(slot, .resource_exhausted);
                    return op_id;
                };
                self.completeOpLocked(slot, enc);
            },
            .create_volume => |r| {
                if (!self.principal.hasRight(.write)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                _ = self.kernel.createVolume(r.name) catch |err| {
                    self.failOpLocked(slot, mapRegErr(err));
                    return op_id;
                };
                self.completeOpLocked(slot, &.{});
            },
            .set_default => |r| {
                if (!self.principal.hasRight(.write)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                self.kernel.setDefaultProvider(r.interface, r.target_uri) catch |err| {
                    self.failOpLocked(slot, if (err == error.NotFound) .not_found else .invalid_argument);
                    return op_id;
                };
                self.completeOpLocked(slot, &.{});
            },
            .start_unit => |r| {
                if (!self.principal.hasRight(.write)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                const sid = self.kernel.startRegisteredService(r.name) catch |err| {
                    self.failOpLocked(slot, mapRegErr(err));
                    return op_id;
                };
                var enc_buf: [16]u8 = undefined;
                const enc = upi.encodeResult(.{ .start_unit = sid }, &enc_buf) catch unreachable;
                self.completeOpLocked(slot, enc);
            },
            .load_module => |r| {
                if (!self.principal.hasRight(.admin) and !self.principal.hasRight(.write)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                var txt_buf: [4096]u8 = undefined;
                const summary = self.kernel.loadDynamicModule(r.path, r.alias, &txt_buf) catch |err| {
                    self.failOpLocked(slot, mapRegErr(err));
                    return op_id;
                };
                const enc = upi.encodeResult(.{ .load_module = summary }, self.scratch) catch {
                    self.failOpLocked(slot, .resource_exhausted);
                    return op_id;
                };
                self.completeOpLocked(slot, enc);
            },
            .unload_module => |r| {
                if (!self.principal.hasRight(.admin) and !self.principal.hasRight(.delete)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                self.kernel.unloadDynamicModule(r.name) catch |err| {
                    self.failOpLocked(slot, mapRegErr(err));
                    return op_id;
                };
                self.completeOpLocked(slot, &.{});
            },
            .list_modules => {
                if (!self.principal.hasRight(.list) and !self.principal.hasRight(.read)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                var txt_buf: [4096]u8 = undefined;
                const summary = self.kernel.formatModules(&txt_buf) catch {
                    self.failOpLocked(slot, .resource_exhausted);
                    return op_id;
                };
                const enc = upi.encodeResult(.{ .list_modules = summary }, self.scratch) catch {
                    self.failOpLocked(slot, .resource_exhausted);
                    return op_id;
                };
                self.completeOpLocked(slot, enc);
            },
            .clone_unit => |r| {
                if (!self.principal.hasRight(.write)) {
                    self.failOpLocked(slot, .permission_denied);
                    return op_id;
                }
                var txt_buf: [4096]u8 = undefined;
                const summary = self.kernel.cloneService(r, &txt_buf) catch |err| {
                    self.failOpLocked(slot, mapRegErr(err));
                    return op_id;
                };
                const enc = upi.encodeResult(.{ .clone_unit = summary }, self.scratch) catch {
                    self.failOpLocked(slot, .resource_exhausted);
                    return op_id;
                };
                self.completeOpLocked(slot, enc);
            },
        }
        return op_id;
    }

    fn mapRegErr(err: anyerror) wire.ErrorCode {
        return switch (err) {
            error.NotFound => .not_found,
            error.ModuleBusy => .busy,
            error.PermissionDenied, error.IncompatibleCapabilities => .permission_denied,
            error.OutOfMemory, error.ResourceExhausted => .resource_exhausted,
            else => .invalid_argument,
        };
    }
};

pub const Kernel = struct {
    gpa: std.mem.Allocator,
    options: KernelOptions,
    cluster_key: [auth.key_len]u8,

    host_io: if (pal.is_hosted) ?std.Io else void = if (pal.is_hosted) null else {},
    host_clock: if (pal.is_hosted) ?pal.HostClock else void = if (pal.is_hosted) null else {},

    // Built-in kernel system services
    fs: ramfs.RamFs,
    kv: kvconfig.KvConfig,
    /// Additional named isolated RamFs volumes (`ufsi://<volume_name>`).
    volumes: std.StringHashMapUnmanaged(*ramfs.RamFs) = .empty,

    mutex: pal.Mutex = .init,
    step_mutex: pal.Mutex = .init,
    services: std.ArrayListUnmanaged(*ServiceRecord) = .empty,
    /// Registered manifest-driven service units and their port bindings.
    registered: std.ArrayListUnmanaged(*RegisteredService) = .empty,
    /// Loaded native kernel modules (static `kmod://` + dynamic `.cmod`).
    native_modules: std.ArrayListUnmanaged(*LoadedNativeModule) = .empty,
    /// Unified service provider registry (`<proto>://<provider>[/<port>]`).
    providers: std.ArrayListUnmanaged(*ProviderEntry) = .empty,
    /// Default provider per `InterfaceId` (indexed 0..8, used for `<proto>://default`).
    default_providers: [9]?*ProviderEntry = @splat(null),

    next_service_id: upi.ServiceId = 1,
    next_token_id: std.atomic.Value(u64) = .init(1),
    shutting_down: std.atomic.Value(bool) = .init(false),

    // Hosted-only optional 1-thread background pump (for external TCP tests).
    pump_active: std.atomic.Value(bool) = .init(false),
    pump_stop: std.atomic.Value(bool) = .init(false),
    pump_group: if (pal.is_hosted) std.Io.Group else void = if (pal.is_hosted) .init else {},

    pub fn initFreestanding(gpa: std.mem.Allocator, options: KernelOptions) !*Kernel {
        const k = try gpa.create(Kernel);
        errdefer gpa.destroy(k);

        k.* = .{
            .gpa = gpa,
            .options = options,
            .cluster_key = auth.deriveKey(options.cluster_secret),
            .fs = ramfs.RamFs.initFreestanding(gpa, .{}),
            .kv = kvconfig.KvConfig.initFreestanding(gpa, .{}),
        };
        errdefer {
            k.fs.deinit();
            k.kv.deinit();
        }

        // Register built-in kernel services (IDs 1..5) in the unified service table
        try k.registerKernelBuiltin("kernel.ufsi", "builtin://ramfs");
        try k.registerKernelBuiltin("kernel.uci", "builtin://kvconfig");
        try k.registerKernelBuiltin("kernel.uni", if (pal.has_host_net) "builtin://netd" else "builtin://netd-disabled");
        try k.registerKernelBuiltin("kernel.upi", "builtin://kernel");
        try k.registerKernelBuiltin("kernel.uconi", "builtin://console");

        // Register built-in kernel providers as defaults (`<proto>://default` -> kernel)
        try k.addProvider(.ufsi, ufsi.version, "kernel", "default", auth.Rights.all, .{ .builtin_ramfs = &k.fs }, true);
        try k.addProvider(.uci, uci.version, "kernel", "default", auth.Rights.all, .builtin_kv, true);
        if (comptime pal.has_host_net) {
            try k.addProvider(.uni, uni.version, "kernel", "default", auth.Rights.all, .builtin_net, true);
        }
        try k.addProvider(.upi, upi.version, "kernel", "default", auth.Rights.all, .builtin_upi, true);
        try k.addProvider(.uconi, uconi.version, "kernel", "default", auth.Rights.all, .builtin_uconi, true);

        // Register built-in static native kernel modules (`kmod://...`)
        try k.registerStaticModule("ramfs", &ramfs_kmod.descriptor);
        try k.registerStaticModule("kvconfig", &kvconfig_kmod.descriptor);
        try k.registerStaticModule("c-memfs", cellaris_static_c_memfs_v1());
        return k;
    }

    /// Hosted-compatible constructor (captures optional `std.Io` for host clock / `UNI`).
    pub fn init(gpa: std.mem.Allocator, io: anytype, options: KernelOptions) !*Kernel {
        const k = try initFreestanding(gpa, options);
        if (comptime pal.is_hosted) {
            if (@TypeOf(io) == std.Io) {
                k.host_io = io;
                k.host_clock = pal.HostClock.init(io);
            }
        }
        return k;
    }

    pub fn clock(self: *Kernel) pal.Clock {
        if (self.options.clock) |c| return c;
        if (comptime pal.is_hosted) {
            if (self.host_clock != null) return self.host_clock.?.clock();
        }
        return pal.noopClock();
    }

    pub fn deinit(self: *Kernel) void {
        self.shutdown();
        for (self.services.items) |rec| rec.deinit(self);
        self.services.deinit(self.gpa);
        for (self.registered.items) |reg| reg.deinit(self.gpa);
        self.registered.deinit(self.gpa);
        for (self.providers.items) |p| p.deinit(self.gpa);
        self.providers.deinit(self.gpa);
        for (self.native_modules.items) |nm| nm.deinit(self);
        self.native_modules.deinit(self.gpa);
        var vit = self.volumes.iterator();
        while (vit.next()) |kv| {
            self.gpa.free(kv.key_ptr.*);
            kv.value_ptr.*.deinit();
            self.gpa.destroy(kv.value_ptr.*);
        }
        self.volumes.deinit(self.gpa);
        self.fs.deinit();
        self.kv.deinit();
        self.gpa.destroy(self);
    }

    /// Signals all managed Wasm services to stop and tears down their runtimes cleanly.
    pub fn shutdown(self: *Kernel) void {
        if (self.shutting_down.swap(true, .acq_rel)) return;
        self.mutex.lock();
        for (self.services.items) |rec| {
            if (rec.kind != .kernel) {
                rec.restart_requested.store(false, .release);
                rec.stop_requested.store(true, .release);
            }
        }
        self.mutex.unlock();

        self.stopBackgroundPump();

        // Drain any still-active service runtimes through one final step pass.
        while (self.hasActiveUserServices()) {
            _ = self.step();
        }
    }

    /// Hosted-only helper: starts a single background pump task calling `step()`
    /// so external threads can perform blocking TCP requests against kernel daemons.
    pub fn startBackgroundPump(self: *Kernel, io: anytype) !void {
        if (comptime !pal.is_hosted) return;
        if (@TypeOf(io) != std.Io) return;
        if (self.pump_active.swap(true, .acq_rel)) return;
        self.host_io = io;
        if (self.host_clock == null) self.host_clock = pal.HostClock.init(io);
        self.pump_stop.store(false, .release);
        self.pump_group.concurrent(io, backgroundPumpTask, .{self}) catch |err| {
            self.pump_active.store(false, .release);
            return err;
        };
    }

    pub fn stopBackgroundPump(self: *Kernel) void {
        if (comptime !pal.is_hosted) return;
        if (!self.pump_active.load(.acquire)) return;
        self.pump_stop.store(true, .release);
        if (self.host_io) |io| {
            self.pump_group.await(io) catch {};
        }
        self.pump_active.store(false, .release);
    }

    fn backgroundPumpTask(self: *Kernel) void {
        if (comptime !pal.is_hosted) return;
        while (!self.pump_stop.load(.acquire)) {
            if (self.options.console) |con| _ = con.pollInput();
            const st = self.step();
            if (st != .progressed) {
                self.clock().idleWait(1);
            }
        }
    }

    fn registerKernelBuiltin(self: *Kernel, name: []const u8, mod_path: []const u8) !void {
        const rec = try self.gpa.create(ServiceRecord);
        errdefer self.gpa.destroy(rec);
        const name_copy = try self.gpa.dupe(u8, name);
        errdefer self.gpa.free(name_copy);
        const mod_copy = try self.gpa.dupe(u8, mod_path);
        errdefer self.gpa.free(mod_copy);

        rec.* = .{
            .id = self.next_service_id,
            .kind = .kernel,
            .restart_policy = .never,
            .fuel = null,
            .name = name_copy,
            .module_path = mod_copy,
            .grants = &.{},
            .state = .running,
            .gpa = self.gpa,
            .max_log_bytes = self.options.max_log_bytes,
        };
        self.next_service_id += 1;
        try self.services.append(self.gpa, rec);
    }

    /// Installs a `.wasm` binary into the kernel's built-in UFSI filesystem.
    pub fn installModule(self: *Kernel, ufsi_path: []const u8, wasm_bytes: []const u8) !void {
        var sess: ramfs.SessionState = undefined;
        self.fs.initSession(&sess);
        defer self.fs.deinitSession(&sess);
        const h = try self.fs.open(&sess, ufsi_path, .read_write, .{ .create = true, .truncate = true });
        defer self.fs.close(&sess, h) catch {};
        var off: u64 = 0;
        while (off < wasm_bytes.len) {
            const chunk = @min(wasm_bytes.len - off, ufsi.max_io_len);
            const written = try self.fs.write(&sess, h, off, wasm_bytes[@intCast(off)..][0..@intCast(chunk)]);
            off += written;
        }
    }

    /// Seeds a key/value entry into the kernel's built-in UCI config store.
    pub fn seedConfig(self: *Kernel, key: []const u8, value: []const u8) !void {
        try self.kv.seed(key, value);
    }

    /// Opens an authorized UPI v1 session endpoint for a native or Wasm caller.
    pub fn openUpiSession(self: *Kernel, principal: auth.Principal) !*UpiSession {
        const s = try self.gpa.create(UpiSession);
        errdefer self.gpa.destroy(s);
        const ops = try self.gpa.alloc(UpiOpSlot, 64);
        errdefer self.gpa.free(ops);
        @memset(ops, .{});
        const scratch = try self.gpa.alloc(u8, wire.max_payload_len);
        s.* = .{
            .kernel = self,
            .gpa = self.gpa,
            .principal = principal,
            .ops = ops,
            .scratch = scratch,
        };
        return s;
    }

    fn validModuleSpec(path: []const u8) bool {
        if (std.mem.startsWith(u8, path, "kmod://")) {
            return path.len > "kmod://".len and path.len <= upi.max_module_len;
        }
        return ufsi.validPath(path);
    }

    /// Registers a new managed Wasm or native service (`.oneshot` or `.daemon`) in `.starting` state.
    /// Execution begins on the next `Kernel.step()`.
    pub fn spawnService(self: *Kernel, req: upi.SpawnRequest) !upi.ServiceId {
        if (req.kind == .kernel or !auth.validSubject(req.name) or !validModuleSpec(req.module_path)) {
            return error.InvalidArgument;
        }

        self.mutex.lock();
        defer self.mutex.unlock();

        if (self.services.items.len >= self.options.max_services) {
            return error.ResourceExhausted;
        }

        const rec = try self.gpa.create(ServiceRecord);
        errdefer self.gpa.destroy(rec);

        const name_copy = try self.gpa.dupe(u8, req.name);
        errdefer self.gpa.free(name_copy);

        const mod_copy = try self.gpa.dupe(u8, req.module_path);
        errdefer self.gpa.free(mod_copy);

        const grants = try self.gpa.alloc(OwnedGrant, req.grants.len);
        var filled: usize = 0;
        errdefer {
            for (grants[0..filled]) |g| {
                self.gpa.free(g.scope);
                self.gpa.free(g.port);
                self.gpa.free(g.target);
            }
            self.gpa.free(grants);
        }
        for (req.grants, 0..) |g, i| {
            const scope_copy = try self.gpa.dupe(u8, g.scope);
            errdefer self.gpa.free(scope_copy);
            const port_src = if (g.port.len > 0) g.port else manifest_mod.default_port_name;
            const port_copy = try self.gpa.dupe(u8, port_src);
            errdefer self.gpa.free(port_copy);
            const target_copy = try self.gpa.dupe(u8, g.target);
            grants[i] = .{
                .interface = g.interface,
                .interface_version = g.interface_version,
                .rights = g.rights,
                .scope = scope_copy,
                .port = port_copy,
                .target = target_copy,
            };
            filled += 1;
        }

        const fuel: ?u64 = if (req.fuel > 0)
            req.fuel
        else if (req.kind == .daemon)
            null
        else
            self.options.default_oneshot_fuel;

        const sid = self.next_service_id;
        self.next_service_id += 1;

        rec.* = .{
            .id = sid,
            .kind = req.kind,
            .restart_policy = req.restart_policy,
            .fuel = fuel,
            .name = name_copy,
            .module_path = mod_copy,
            .grants = grants,
            .state = .starting,
            .gpa = self.gpa,
            .max_log_bytes = self.options.max_log_bytes,
        };

        try self.services.append(self.gpa, rec);
        return sid;
    }

    pub fn stopService(self: *Kernel, id: upi.ServiceId) error{ NotFound, PermissionDenied }!void {
        self.mutex.lock();
        defer self.mutex.unlock();
        const rec = self.findServiceLocked(id) orelse return error.NotFound;
        if (rec.kind == .kernel) return error.PermissionDenied;
        rec.restart_requested.store(false, .release);
        rec.stop_requested.store(true, .release);
    }

    /// Restarts an existing managed service (running or exited/failed/killed)
    /// reusing its service ID, module path, and granted capabilities.
    pub fn restartService(self: *Kernel, id: upi.ServiceId) error{ NotFound, PermissionDenied }!void {
        self.mutex.lock();
        defer self.mutex.unlock();
        const rec = self.findServiceLocked(id) orelse return error.NotFound;
        if (rec.kind == .kernel) return error.PermissionDenied;
        if (rec.runtime != null or !rec.state.isTerminal()) {
            rec.restart_requested.store(true, .release);
            rec.stop_requested.store(true, .release);
        } else {
            rec.stop_requested.store(false, .release);
            rec.restart_requested.store(false, .release);
            rec.exit_code = 0;
            rec.restarts += 1;
            rec.state = .starting;
            rec.logLine("[kernel] service restarted via UPI.RESTART");
        }
    }

    /// Starts all declarative service units stored in UCI (`svc.<name>.enabled == "true"`).
    /// Supported keys per unit `<name>`:
    ///   * `svc.<name>.module`  (required, e.g. `/http-server.wasm`)
    ///   * `svc.<name>.kind`    (`daemon` | `oneshot`, default `daemon`)
    ///   * `svc.<name>.restart` (`never` | `on-failure` | `always`, default `on-failure`)
    ///   * `svc.<name>.grants`  (comma/space-separated grant specs, e.g. `ufsi,uci:webapp.:ro`)
    ///   * `svc.<name>.enabled` (`true` | `false`)
    pub fn startEnabledUnits(self: *Kernel) !u32 {
        // Snapshot enabled unit names under kv lock so we don't hold kv lock while spawning.
        var names: std.ArrayListUnmanaged([]u8) = .empty;
        defer {
            for (names.items) |n| self.gpa.free(n);
            names.deinit(self.gpa);
        }

        self.kv.rwlock.lockShared();
        {
            var it = self.kv.entries.iterator();
            while (it.next()) |kv| {
                const k = kv.key_ptr.*;
                const v = kv.value_ptr.*;
                if (!std.mem.startsWith(u8, k, "svc.")) continue;
                if (!std.mem.endsWith(u8, k, ".enabled")) continue;
                if (!std.mem.eql(u8, v, "true")) continue;
                const inner = k["svc.".len .. k.len - ".enabled".len];
                if (inner.len == 0 or std.mem.indexOfScalar(u8, inner, '.') != null) continue;
                try names.append(self.gpa, try self.gpa.dupe(u8, inner));
            }
        }
        self.kv.rwlock.unlockShared();

        var started: u32 = 0;
        for (names.items) |unit_name| {
            // If registered via `svc register`, use manifest + port binding launcher.
            if (self.findRegistered(unit_name) != null) {
                _ = self.startRegisteredService(unit_name) catch continue;
                started += 1;
                continue;
            }

            var kbuf: [128]u8 = undefined;
            var mod_buf: [upi.max_module_len]u8 = undefined;
            var kind_buf: [32]u8 = undefined;
            var restart_buf: [32]u8 = undefined;
            var grants_str_buf: [512]u8 = undefined;

            const mod_key = std.fmt.bufPrint(&kbuf, "svc.{s}.module", .{unit_name}) catch continue;
            const mod_path = self.copyKvDirect(mod_key, &mod_buf) orelse continue;

            const kind_key = std.fmt.bufPrint(&kbuf, "svc.{s}.kind", .{unit_name}) catch continue;
            const kind_str = self.copyKvDirect(kind_key, &kind_buf) orelse "daemon";
            const kind: upi.ServiceKind = if (std.mem.eql(u8, kind_str, "oneshot")) .oneshot else .daemon;

            const rst_key = std.fmt.bufPrint(&kbuf, "svc.{s}.restart", .{unit_name}) catch continue;
            const rst_str = self.copyKvDirect(rst_key, &restart_buf) orelse (if (kind == .daemon) "on-failure" else "never");
            const restart_policy: upi.RestartPolicy = if (std.mem.eql(u8, rst_str, "always"))
                .always
            else if (std.mem.eql(u8, rst_str, "never"))
                .never
            else
                .on_failure;

            const g_key = std.fmt.bufPrint(&kbuf, "svc.{s}.grants", .{unit_name}) catch continue;
            const g_str = self.copyKvDirect(g_key, &grants_str_buf) orelse "";

            var grants_arr: [upi.max_grants]upi.CapGrant = undefined;
            var g_count: usize = 0;
            var tok_it = std.mem.tokenizeAny(u8, g_str, ", \t");
            while (tok_it.next()) |spec| {
                if (g_count >= upi.max_grants) break;
                if (parseUnitGrantSpec(spec)) |gr| {
                    grants_arr[g_count] = gr;
                    g_count += 1;
                }
            }

            _ = self.spawnService(.{
                .kind = kind,
                .restart_policy = restart_policy,
                .fuel = 0,
                .name = unit_name,
                .module_path = mod_path,
                .grants = grants_arr[0..g_count],
            }) catch continue;
            started += 1;
        }
        return started;
    }

    pub fn copyKvDirect(self: *Kernel, key: []const u8, out: []u8) ?[]const u8 {
        self.kv.rwlock.lockShared();
        defer self.kv.rwlock.unlockShared();
        const val = self.kv.entries.get(key) orelse return null;
        if (val.len > out.len) return null;
        @memcpy(out[0..val.len], val);
        return out[0..val.len];
    }

    fn parseRightsTag(tag: []const u8) auth.Rights {
        if (std.mem.eql(u8, tag, "ro")) return auth.Rights.read_only;
        if (std.mem.eql(u8, tag, "all")) return auth.Rights.all;
        return auth.Rights.read_write;
    }

    fn parseUnitGrantSpec(spec: []const u8) ?upi.CapGrant {
        if (std.mem.eql(u8, spec, "ufsi")) return .{ .interface = .ufsi, .rights = auth.Rights.read_write, .scope = "*" };
        if (std.mem.startsWith(u8, spec, "ufsi:")) {
            const rest = spec["ufsi:".len..];
            if (std.mem.eql(u8, rest, "ro") or std.mem.eql(u8, rest, "rw") or std.mem.eql(u8, rest, "all")) {
                return .{ .interface = .ufsi, .rights = parseRightsTag(rest), .scope = "*" };
            }
            if (std.mem.lastIndexOfScalar(u8, rest, ':')) |colon| {
                return .{ .interface = .ufsi, .scope = rest[0..colon], .rights = parseRightsTag(rest[colon + 1 ..]) };
            }
            return .{ .interface = .ufsi, .scope = rest, .rights = auth.Rights.read_write };
        }
        if (std.mem.eql(u8, spec, "upi")) return .{ .interface = .upi, .rights = auth.Rights.all, .scope = "*" };
        if (std.mem.startsWith(u8, spec, "upi:")) {
            return .{ .interface = .upi, .rights = parseRightsTag(spec["upi:".len..]), .scope = "*" };
        }
        if (std.mem.eql(u8, spec, "uconi")) return .{ .interface = .uconi, .rights = auth.Rights.read_write, .scope = "*" };
        if (std.mem.startsWith(u8, spec, "uci:")) {
            const rest = spec["uci:".len..];
            if (std.mem.lastIndexOfScalar(u8, rest, ':')) |colon| {
                return .{ .interface = .uci, .scope = rest[0..colon], .rights = parseRightsTag(rest[colon + 1 ..]) };
            }
            return .{ .interface = .uci, .scope = rest, .rights = auth.Rights.read_write };
        }
        if (std.mem.startsWith(u8, spec, "uni:")) {
            return .{ .interface = .uni, .scope = spec["uni:".len..], .rights = auth.Rights.read_write };
        }
        return null;
    }

    pub fn hasActiveUserServices(self: *Kernel) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.services.items) |rec| {
            if (rec.kind != .kernel and (!rec.state.isTerminal() or rec.runtime != null)) {
                return true;
            }
        }
        return false;
    }

    /// Executes ONE round-robin pass across all active managed Wasm services.
    /// Safe to call directly in a bare-metal kernel loop (zero OS threads).
    pub fn step(self: *Kernel) StepStatus {
        self.step_mutex.lock();
        defer self.step_mutex.unlock();

        var any_active = false;
        var any_progressed = false;

        var i: usize = 0;
        while (true) {
            self.mutex.lock();
            if (i >= self.services.items.len) {
                self.mutex.unlock();
                break;
            }
            const rec = self.services.items[i];
            const kind = rec.kind;
            const state = rec.state;
            self.mutex.unlock();
            i += 1;

            if (kind == .kernel) continue;
            if (state.isTerminal() and rec.runtime == null) continue;

            any_active = true;
            if (self.stepSingleService(rec)) {
                any_progressed = true;
            }
        }

        if (!any_active) return .no_active_services;
        return if (any_progressed) .progressed else .idle;
    }

    /// Drives the kernel until service `id` reaches a terminal state.
    /// If the hosted background pump is running, waits on it; otherwise drives `step()` directly.
    pub fn waitService(self: *Kernel, id: upi.ServiceId) error{NotFound}!upi.WaitResult {
        while (true) {
            if (self.pollWaitResult(id)) |res| return res;
            if (!self.serviceExists(id)) return error.NotFound;

            if (self.pump_active.load(.acquire)) {
                self.clock().idleWait(1);
                continue;
            }

            if (self.options.console) |con| _ = con.pollInput();
            const st = self.step();
            if (st != .progressed) {
                self.clock().idleWait(1);
            }
        }
    }

    pub fn getBoundPort(self: *Kernel, id: upi.ServiceId) u16 {
        self.mutex.lock();
        defer self.mutex.unlock();
        const rec = self.findServiceLocked(id) orelse return 0;
        return rec.bound_port.load(.acquire);
    }

    pub fn copyLogs(self: *Kernel, gpa: std.mem.Allocator, id: upi.ServiceId) ![]u8 {
        self.mutex.lock();
        const rec = self.findServiceLocked(id) orelse {
            self.mutex.unlock();
            return error.NotFound;
        };
        self.mutex.unlock();

        rec.log_mutex.lock();
        defer rec.log_mutex.unlock();
        return gpa.dupe(u8, rec.log_buf.items);
    }

    fn serviceExists(self: *Kernel, id: upi.ServiceId) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.findServiceLocked(id) != null;
    }

    fn pollWaitResult(self: *Kernel, id: upi.ServiceId) ?upi.WaitResult {
        self.mutex.lock();
        defer self.mutex.unlock();
        const rec = self.findServiceLocked(id) orelse return null;
        if (!rec.state.isTerminal()) return null;
        return .{
            .state = rec.state,
            .exit_code = rec.exit_code,
            .instructions = rec.instructions,
            .goroutines = rec.goroutines,
        };
    }

    fn encodeServiceList(self: *Kernel, out: []u8) ![]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();
        var e: wire.Encoder = .{ .buf = out };
        try e.int(u16, @intCast(self.services.items.len));
        for (self.services.items) |rec| {
            try upi.encodeServiceInfo(&e, .{
                .id = rec.id,
                .kind = rec.kind,
                .state = rec.state,
                .restart_policy = rec.restart_policy,
                .exit_code = rec.exit_code,
                .goroutines = rec.goroutines,
                .restarts = rec.restarts,
                .instructions = rec.instructions,
                .peak_mem_bytes = rec.peak_mem_bytes,
                .name = rec.name,
                .module_path = rec.module_path,
            });
        }
        return e.written();
    }

    fn encodeServiceInfo(self: *Kernel, id: upi.ServiceId, out: []u8) ![]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();
        const rec = self.findServiceLocked(id) orelse return error.NotFound;
        var e: wire.Encoder = .{ .buf = out };
        try upi.encodeServiceInfo(&e, .{
            .id = rec.id,
            .kind = rec.kind,
            .state = rec.state,
            .restart_policy = rec.restart_policy,
            .exit_code = rec.exit_code,
            .goroutines = rec.goroutines,
            .restarts = rec.restarts,
            .instructions = rec.instructions,
            .peak_mem_bytes = rec.peak_mem_bytes,
            .name = rec.name,
            .module_path = rec.module_path,
        });
        return e.written();
    }

    fn encodeServiceLogs(self: *Kernel, id: upi.ServiceId, offset: u32, max_len: u32, out: []u8) ![]u8 {
        self.mutex.lock();
        const rec = self.findServiceLocked(id) orelse {
            self.mutex.unlock();
            return error.NotFound;
        };
        self.mutex.unlock();

        rec.log_mutex.lock();
        defer rec.log_mutex.unlock();

        const total: u32 = @intCast(rec.log_buf.items.len);
        const data: []const u8 = if (offset >= total)
            &.{}
        else blk: {
            const avail = total - offset;
            const n = @min(avail, max_len);
            break :blk rec.log_buf.items[offset..][0..n];
        };
        return upi.encodeResult(.{ .logs = .{ .total_len = total, .data = data } }, out);
    }

    fn findServiceLocked(self: *const Kernel, id: upi.ServiceId) ?*ServiceRecord {
        for (self.services.items) |rec| {
            if (rec.id == id) return rec;
        }
        return null;
    }

    fn readModuleFromFs(self: *Kernel, path: []const u8) ![]u8 {
        var sess: ramfs.SessionState = undefined;
        self.fs.initSession(&sess);
        defer self.fs.deinitSession(&sess);

        const h = try self.fs.open(&sess, path, .read, .{});
        defer self.fs.close(&sess, h) catch {};

        // Heap-allocated chunk buffer (avoids 32 KiB on bare-metal kernel stack).
        const chunk = try self.gpa.alloc(u8, ufsi.max_io_len);
        defer self.gpa.free(chunk);

        var out: std.ArrayListUnmanaged(u8) = .empty;
        errdefer out.deinit(self.gpa);
        var off: u64 = 0;
        while (true) {
            const r = try self.fs.read(&sess, h, off, chunk);
            if (r.len == 0) break;
            try out.appendSlice(self.gpa, chunk[0..r.len]);
            off += r.len;
            if (r.eof) break;
        }
        return out.toOwnedSlice(self.gpa);
    }

    // -------------------------------------------------------------------------
    // Multi-Instance Provider Registry, Named Volumes & Manifest Registration
    // -------------------------------------------------------------------------

    fn addProvider(
        self: *Kernel,
        interface: wire.InterfaceId,
        interface_version: u16,
        provider_name: []const u8,
        port_name: []const u8,
        rights: auth.Rights,
        target: ProviderTarget,
        make_default: bool,
    ) !void {
        const entry = try self.gpa.create(ProviderEntry);
        errdefer self.gpa.destroy(entry);
        const pname = try self.gpa.dupe(u8, provider_name);
        errdefer self.gpa.free(pname);
        const port = try self.gpa.dupe(u8, port_name);
        errdefer self.gpa.free(port);

        entry.* = .{
            .interface = interface,
            .interface_version = interface_version,
            .provider_name = pname,
            .port_name = port,
            .rights = rights,
            .target = target,
        };
        try self.providers.append(self.gpa, entry);
        const idx = @intFromEnum(interface);
        if (make_default and idx < self.default_providers.len) {
            self.default_providers[idx] = entry;
        }
    }

    /// Creates a new isolated in-kernel `RamFs` instance registered as `ufsi://<name>`.
    pub fn createVolume(self: *Kernel, name: []const u8) !*ramfs.RamFs {
        if (!auth.validSubject(name) or std.mem.eql(u8, name, "default") or std.mem.eql(u8, name, "kernel")) {
            return error.InvalidArgument;
        }
        self.mutex.lock();
        defer self.mutex.unlock();

        if (self.volumes.get(name)) |existing| return existing;

        const vol = try self.gpa.create(ramfs.RamFs);
        errdefer self.gpa.destroy(vol);
        vol.* = ramfs.RamFs.initFreestanding(self.gpa, .{});
        errdefer vol.deinit();

        const key = try self.gpa.dupe(u8, name);
        errdefer self.gpa.free(key);
        try self.volumes.put(self.gpa, key, vol);

        try self.addProvider(.ufsi, ufsi.version, name, "default", auth.Rights.all, .{ .builtin_ramfs = vol }, false);
        return vol;
    }

    pub fn getVolume(self: *Kernel, name: []const u8) ?*ramfs.RamFs {
        if (std.mem.eql(u8, name, "default") or std.mem.eql(u8, name, "kernel")) return &self.fs;
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.volumes.get(name);
    }

    fn resolveProviderLocked(self: *const Kernel, iface: wire.InterfaceId, target_uri: []const u8) ?*ProviderEntry {
        const idx = @intFromEnum(iface);
        if (target_uri.len == 0) {
            return if (idx < self.default_providers.len) self.default_providers[idx] else null;
        }
        const parsed = manifest_mod.parseTargetUri(target_uri) orelse return null;
        if (parsed.interface != iface) return null;
        if (std.mem.eql(u8, parsed.provider, manifest_mod.default_port_name) and parsed.port.len == 0) {
            return if (idx < self.default_providers.len) self.default_providers[idx] else null;
        }

        // Exact provider + port match (or provider + "default" when port omitted)
        var sole_match: ?*ProviderEntry = null;
        var match_count: usize = 0;
        for (self.providers.items) |p| {
            if (p.interface != iface) continue;
            if (!std.mem.eql(u8, p.provider_name, parsed.provider)) continue;
            if (parsed.port.len > 0) {
                if (std.mem.eql(u8, p.port_name, parsed.port)) return p;
            } else {
                if (std.mem.eql(u8, p.port_name, manifest_mod.default_port_name)) return p;
                sole_match = p;
                match_count += 1;
            }
        }
        if (parsed.port.len == 0 and match_count == 1) return sole_match;
        return null;
    }

    fn resolveProvider(self: *Kernel, iface: wire.InterfaceId, target_uri: []const u8) ?*ProviderEntry {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.resolveProviderLocked(iface, target_uri);
    }

    fn findProviderChannelLocked(self: *const Kernel, provider_name: []const u8, port_name: []const u8) ?*channel_mod.ProviderChannel {
        for (self.providers.items) |p| {
            if (p.target != .wasm_channel) continue;
            if (std.mem.eql(u8, p.provider_name, provider_name) and std.mem.eql(u8, p.port_name, port_name)) {
                return p.target.wasm_channel;
            }
        }
        return null;
    }

    fn findNativePortLocked(self: *const Kernel, provider_name: []const u8, port_name: []const u8) ?*kmod_abi.NativePort {
        for (self.providers.items) |p| {
            if (p.target != .native_port) continue;
            if (std.mem.eql(u8, p.provider_name, provider_name) and std.mem.eql(u8, p.port_name, port_name)) {
                return p.target.native_port;
            }
        }
        return null;
    }

    fn isProviderActiveLocked(self: *const Kernel, provider_name: []const u8, port_name: []const u8) bool {
        if (self.findProviderChannelLocked(provider_name, port_name)) |ch| return ch.isActive();
        if (self.findNativePortLocked(provider_name, port_name)) |np| return np.isActive();
        return false;
    }

    // -------------------------------------------------------------------------
    // Native Kernel Module Registry (static `kmod://` + dynamic `.cmod`)
    // -------------------------------------------------------------------------

    /// Registers a compile-time static native kernel module (`kmod://<name>`).
    pub fn registerStaticModule(self: *Kernel, name: []const u8, desc: *const kmod_abi.ModuleDesc) !void {
        if (!auth.validSubject(name) or desc.abi_version != kmod_abi.abi_version) {
            return error.InvalidArgument;
        }
        const m = try manifest_mod.parse(desc.manifestSlice());

        self.mutex.lock();
        defer self.mutex.unlock();

        const nm = try self.gpa.create(LoadedNativeModule);
        errdefer self.gpa.destroy(nm);
        const name_copy = try self.gpa.dupe(u8, name);
        errdefer self.gpa.free(name_copy);
        const src_copy = try std.fmt.allocPrint(self.gpa, "kmod://{s}", .{name});
        errdefer self.gpa.free(src_copy);

        nm.* = .{
            .name = name_copy,
            .source_path = src_copy,
            .desc = desc,
            .manifest = m,
            .backing = .static,
        };
        try self.native_modules.append(self.gpa, nm);
    }

    fn findNativeModuleLocked(self: *const Kernel, spec: []const u8) ?*LoadedNativeModule {
        const lookup_name = if (std.mem.startsWith(u8, spec, "kmod://"))
            spec["kmod://".len..]
        else
            spec;

        for (self.native_modules.items) |nm| {
            if (std.mem.eql(u8, nm.name, lookup_name) or std.mem.eql(u8, nm.source_path, spec)) {
                return nm;
            }
        }
        return null;
    }

    /// Loads a dynamically compiled native `.cmod` module from UFSI (`dlopen` on host,
    /// in-kernel ELF64 PIC loader with I-cache sync on bare-metal `aarch64`).
    pub fn loadDynamicModule(self: *Kernel, ufsi_path: []const u8, alias: []const u8, out_summary: []u8) ![]const u8 {
        if (!self.options.allow_dynamic_native_modules) return error.PermissionDenied;
        if (!ufsi.validPath(ufsi_path)) return error.InvalidArgument;

        const bytes = self.readModuleFromFs(ufsi_path) catch return error.NotFound;
        defer self.gpa.free(bytes);

        var handle = try dyn_loader.DynamicHandle.load(self.gpa, self.host_io, bytes);
        errdefer handle.unload(self.gpa, self.host_io);

        const m = try manifest_mod.parse(handle.desc.manifestSlice());
        const mod_name = if (alias.len > 0) alias else m.id();
        if (!auth.validSubject(mod_name)) return error.InvalidArgument;

        self.mutex.lock();
        defer self.mutex.unlock();

        // Check for existing module with the same name
        for (self.native_modules.items, 0..) |existing, idx| {
            if (std.mem.eql(u8, existing.name, mod_name)) {
                if (existing.backing == .static) return error.PermissionDenied;
                if (existing.refcount > 0) return error.ModuleBusy;
                self.removeRegisteredForModuleLocked(existing.name, existing.source_path);
                _ = self.native_modules.orderedRemove(idx);
                existing.deinit(self);
                break;
            }
        }

        const nm = try self.gpa.create(LoadedNativeModule);
        errdefer self.gpa.destroy(nm);
        const name_copy = try self.gpa.dupe(u8, mod_name);
        errdefer self.gpa.free(name_copy);
        const src_copy = try self.gpa.dupe(u8, ufsi_path);
        errdefer self.gpa.free(src_copy);

        nm.* = .{
            .name = name_copy,
            .source_path = src_copy,
            .desc = handle.desc,
            .manifest = m,
            .backing = .{ .dynamic = handle },
        };
        try self.native_modules.append(self.gpa, nm);

        return std.fmt.bufPrint(out_summary, "loaded native module '{s}' from {s} (abi=v{d}, provides={d}, depends={d})\n", .{
            nm.name,
            nm.source_path,
            nm.desc.abi_version,
            nm.manifest.provides().len,
            nm.manifest.depends().len,
        }) catch out_summary[0..0];
    }

    fn removeRegisteredForModuleLocked(self: *Kernel, mod_name: []const u8, mod_src: []const u8) void {
        var i: usize = 0;
        while (i < self.registered.items.len) {
            const reg = self.registered.items[i];
            const matches_kmod = std.mem.startsWith(u8, reg.module_path, "kmod://") and
                std.mem.eql(u8, reg.module_path["kmod://".len..], mod_name);
            if (reg.is_native and (std.mem.eql(u8, reg.module_path, mod_src) or matches_kmod)) {
                self.removeProvidersForServiceLocked(reg.name);
                _ = self.registered.orderedRemove(i);
                reg.deinit(self.gpa);
            } else {
                i += 1;
            }
        }
    }

    /// Unloads a dynamically loaded `.cmod` module if no active service instances reference it.
    pub fn unloadDynamicModule(self: *Kernel, name: []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();

        const target_name = if (std.mem.startsWith(u8, name, "kmod://")) name["kmod://".len..] else name;
        for (self.native_modules.items, 0..) |nm, idx| {
            if (std.mem.eql(u8, nm.name, target_name) or std.mem.eql(u8, nm.source_path, name)) {
                if (nm.backing == .static) return error.PermissionDenied;
                if (nm.refcount > 0) return error.ModuleBusy;
                self.removeRegisteredForModuleLocked(nm.name, nm.source_path);
                _ = self.native_modules.orderedRemove(idx);
                nm.deinit(self);
                return;
            }
        }
        return error.NotFound;
    }

    pub fn formatModules(self: *Kernel, out: []u8) ![]const u8 {
        self.mutex.lock();
        defer self.mutex.unlock();

        var pos: usize = 0;
        pos += (std.fmt.bufPrint(out[pos..], "MODULE           KIND     REFS  PROVIDES               SOURCE\n", .{}) catch return out[0..pos]).len;
        for (self.native_modules.items) |nm| {
            const kind_str: []const u8 = switch (nm.backing) {
                .static => "static",
                .dynamic => "dynamic",
            };
            var pbuf: [64]u8 = undefined;
            var plen: usize = 0;
            for (nm.manifest.provides(), 0..) |*pr, idx| {
                const sep: []const u8 = if (idx > 0) "," else "";
                const piece = std.fmt.bufPrint(pbuf[plen..], "{s}{s}/{s}", .{ sep, pr.interface.name(), pr.port() }) catch break;
                plen += piece.len;
            }
            const prov_str: []const u8 = if (plen > 0) pbuf[0..plen] else "-";
            pos += (std.fmt.bufPrint(out[pos..], "{s:<16} {s:<8} {d:<5} {s:<22} {s}\n", .{
                nm.name,
                kind_str,
                nm.refcount,
                prov_str,
                nm.source_path,
            }) catch return out[0..pos]).len;
        }
        return out[0..pos];
    }

    pub fn setDefaultProvider(self: *Kernel, iface: wire.InterfaceId, target_uri: []const u8) error{ NotFound, InvalidArgument }!void {
        const idx = @intFromEnum(iface);
        if (idx >= self.default_providers.len) return error.InvalidArgument;
        self.mutex.lock();
        defer self.mutex.unlock();
        const entry = self.resolveProviderLocked(iface, target_uri) orelse return error.NotFound;
        self.default_providers[idx] = entry;
    }

    fn findRegisteredLocked(self: *const Kernel, name: []const u8) ?*RegisteredService {
        for (self.registered.items) |r| {
            if (std.mem.eql(u8, r.name, name)) return r;
        }
        return null;
    }

    fn findRegistered(self: *Kernel, name: []const u8) ?*RegisteredService {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.findRegisteredLocked(name);
    }

    fn removeProvidersForServiceLocked(self: *Kernel, service_name: []const u8) void {
        var i: usize = 0;
        while (i < self.providers.items.len) {
            const p = self.providers.items[i];
            if ((p.target == .wasm_channel or p.target == .native_port) and std.mem.eql(u8, p.provider_name, service_name)) {
                // Reset default pointer if it referenced this provider
                const idx = @intFromEnum(p.interface);
                if (idx < self.default_providers.len and self.default_providers[idx] == p) {
                    self.default_providers[idx] = null;
                    for (self.providers.items) |cand| {
                        if (cand != p and cand.interface == p.interface and std.mem.eql(u8, cand.provider_name, "kernel")) {
                            self.default_providers[idx] = cand;
                            break;
                        }
                    }
                }
                _ = self.providers.orderedRemove(i);
                p.deinit(self.gpa);
            } else {
                i += 1;
            }
        }
    }

    /// Registers a service from either a `.wasm` binary stored in UFSI, a static native
    /// kernel module (`kmod://<name>`), or a loaded/loadable dynamic `.cmod` binary.
    /// Parses its embedded manifest, creates provider ports for `[[provides]]`, and
    /// auto-binds required `default` dependencies to `<proto>://default`.
    pub fn registerService(self: *Kernel, req: upi.RegisterRequest, out_summary: []u8) ![]const u8 {
        if (!auth.validSubject(req.name) or !validModuleSpec(req.module_path)) {
            return error.InvalidArgument;
        }

        // Check if this refers to a native kernel module (`kmod://...` or `.cmod`)
        var is_native = false;
        var parsed_manifest: ?manifest_mod.Manifest = null;

        if (std.mem.startsWith(u8, req.module_path, "kmod://")) {
            self.mutex.lock();
            const nm = self.findNativeModuleLocked(req.module_path);
            if (nm) |found| {
                is_native = true;
                parsed_manifest = found.manifest;
            }
            self.mutex.unlock();
            if (!is_native) return error.NotFound;
        } else if (std.mem.endsWith(u8, req.module_path, ".cmod")) {
            // Check already loaded, otherwise auto-load from UFSI if allowed
            self.mutex.lock();
            const existing_nm = self.findNativeModuleLocked(req.module_path);
            if (existing_nm) |found| {
                is_native = true;
                parsed_manifest = found.manifest;
            }
            self.mutex.unlock();

            if (!is_native) {
                var tmp_sum: [512]u8 = undefined;
                _ = try self.loadDynamicModule(req.module_path, "", &tmp_sum);
                self.mutex.lock();
                const loaded_nm = self.findNativeModuleLocked(req.module_path);
                if (loaded_nm) |found| {
                    is_native = true;
                    parsed_manifest = found.manifest;
                }
                self.mutex.unlock();
                if (!is_native) return error.NotFound;
            }
        } else {
            const wasm_bytes = self.readModuleFromFs(req.module_path) catch return error.NotFound;
            defer self.gpa.free(wasm_bytes);

            parsed_manifest = if (wasm_mod.extractManifestToml(wasm_bytes)) |toml|
                try manifest_mod.parse(toml)
            else
                null;
        }

        const kind: upi.ServiceKind = switch (req.kind_hint) {
            1 => .oneshot,
            2 => .daemon,
            else => if (parsed_manifest) |*m| (if (m.defaultIsDaemon()) .daemon else .oneshot) else .daemon,
        };

        const restart_policy: upi.RestartPolicy = switch (req.restart_hint) {
            1 => .never,
            2 => .on_failure,
            3 => .always,
            else => blk: {
                if (parsed_manifest) |*m| {
                    switch (m.restart_hint) {
                        .never => break :blk .never,
                        .on_failure => break :blk .on_failure,
                        .always => break :blk .always,
                        .unspecified => {},
                    }
                }
                break :blk if (kind == .daemon) .on_failure else .never;
            },
        };

        self.mutex.lock();
        defer self.mutex.unlock();

        // Replace existing registration with the same name cleanly
        for (self.registered.items, 0..) |existing, idx| {
            if (std.mem.eql(u8, existing.name, req.name)) {
                self.removeProvidersForServiceLocked(req.name);
                _ = self.registered.orderedRemove(idx);
                existing.deinit(self.gpa);
                break;
            }
        }

        const reg = try self.gpa.create(RegisteredService);
        errdefer self.gpa.destroy(reg);
        const name_copy = try self.gpa.dupe(u8, req.name);
        errdefer self.gpa.free(name_copy);
        const mod_copy = try self.gpa.dupe(u8, req.module_path);
        errdefer self.gpa.free(mod_copy);

        reg.* = .{
            .name = name_copy,
            .module_path = mod_copy,
            .is_native = is_native,
            .kind = kind,
            .restart_policy = restart_policy,
            .manifest = parsed_manifest,
        };
        errdefer reg.deinit(self.gpa);

        if (parsed_manifest) |*m| {
            // Register provider ports (`NativePort` for native modules, `ProviderChannel` for Wasm)
            for (m.provides()) |*prov| {
                if (is_native) {
                    const np = try kmod_abi.NativePort.init(
                        self.gpa,
                        prov.port(),
                        prov.interface,
                        prov.interface_version,
                        prov.rights,
                    );
                    errdefer np.deinit();
                    try self.addProvider(
                        prov.interface,
                        prov.interface_version,
                        req.name,
                        prov.port(),
                        prov.rights,
                        .{ .native_port = np },
                        false,
                    );
                } else {
                    const ch = try channel_mod.ProviderChannel.init(
                        self.gpa,
                        prov.interface,
                        prov.interface_version,
                        prov.rights,
                    );
                    errdefer ch.deinit();
                    try self.addProvider(
                        prov.interface,
                        prov.interface_version,
                        req.name,
                        prov.port(),
                        prov.rights,
                        .{ .wasm_channel = ch },
                        false,
                    );
                }
            }

            // Auto-bind required `"default"` ports to `<proto>://default` if a default provider exists.
            // Explicitly named required ports (e.g. `port = "logs"`) remain unbound until `svc bind`.
            for (m.depends()) |*dep| {
                if (!dep.required or !dep.isDefaultPort()) continue;
                const d_idx = @intFromEnum(dep.interface);
                if (d_idx < self.default_providers.len and self.default_providers[d_idx] != null) {
                    var ubuf: [64]u8 = undefined;
                    const def_uri = std.fmt.bufPrint(&ubuf, "{s}://default", .{dep.interface.name()}) catch continue;
                    try reg.bindings.append(self.gpa, .{
                        .port_name = try self.gpa.dupe(u8, dep.port()),
                        .target_uri = try self.gpa.dupe(u8, def_uri),
                        .scope = try self.gpa.dupe(u8, "*"),
                    });
                }
            }
        }

        try self.registered.append(self.gpa, reg);

        // Mirror unit metadata into UCI so `svc units`, `svc enable`, and boot autostart see it.
        var kbuf: [128]u8 = undefined;
        if (std.fmt.bufPrint(&kbuf, "svc.{s}.module", .{req.name})) |k| self.kv.seed(k, req.module_path) catch {} else |_| {}
        if (std.fmt.bufPrint(&kbuf, "svc.{s}.kind", .{req.name})) |k| self.kv.seed(k, @tagName(kind)) catch {} else |_| {}
        const rst_str: []const u8 = switch (restart_policy) {
            .never => "never",
            .on_failure => "on-failure",
            .always => "always",
        };
        if (std.fmt.bufPrint(&kbuf, "svc.{s}.restart", .{req.name})) |k| self.kv.seed(k, rst_str) catch {} else |_| {}
        if (std.fmt.bufPrint(&kbuf, "svc.{s}.enabled", .{req.name})) |k| {
            var tmp: [16]u8 = undefined;
            if (self.copyKvDirect(k, &tmp) == null) self.kv.seed(k, "false") catch {};
        } else |_| {}

        return formatRegisteredSummaryLocked(self, reg, out_summary);
    }

    /// Clones an existing registered service (`source_name`) into a new independent
    /// registered service (`new_name`) with its own `[[provides]]` ports, a deep copy
    /// of all port bindings, and a copy of all `<source_name>.*` UCI config keys into
    /// `<new_name>.*`. Works identically for Wasm, static `kmod://`, and dynamic `.cmod`.
    pub fn cloneService(self: *Kernel, req: upi.CloneRequest, out_summary: []u8) ![]const u8 {
        if (!auth.validSubject(req.source_name) or !auth.validSubject(req.new_name)) {
            return error.InvalidArgument;
        }
        if (std.mem.eql(u8, req.source_name, req.new_name)) {
            return error.InvalidArgument;
        }

        self.mutex.lock();
        defer self.mutex.unlock();

        const src = self.findRegisteredLocked(req.source_name) orelse return error.NotFound;

        const kind: upi.ServiceKind = switch (req.kind_hint) {
            1 => .oneshot,
            2 => .daemon,
            else => src.kind,
        };
        const restart_policy: upi.RestartPolicy = switch (req.restart_hint) {
            1 => .never,
            2 => .on_failure,
            3 => .always,
            else => src.restart_policy,
        };

        // Snapshot metadata from `src` before replacing any existing registration named `new_name`
        const mod_copy = try self.gpa.dupe(u8, src.module_path);
        errdefer self.gpa.free(mod_copy);
        const name_copy = try self.gpa.dupe(u8, req.new_name);
        errdefer self.gpa.free(name_copy);

        const reg = try self.gpa.create(RegisteredService);
        errdefer self.gpa.destroy(reg);
        reg.* = .{
            .name = name_copy,
            .module_path = mod_copy,
            .is_native = src.is_native,
            .kind = kind,
            .restart_policy = restart_policy,
            .manifest = src.manifest,
        };
        errdefer {
            // reg.deinit frees name_copy & mod_copy, so avoid double-free via manual cleanup on err
            for (reg.bindings.items) |*b| b.deinit(self.gpa);
            reg.bindings.deinit(self.gpa);
        }

        // Deep-copy all port bindings from `src`
        for (src.bindings.items) |*b| {
            const pn = try self.gpa.dupe(u8, b.port_name);
            errdefer self.gpa.free(pn);
            const tu = try self.gpa.dupe(u8, b.target_uri);
            errdefer self.gpa.free(tu);
            const sc = try self.gpa.dupe(u8, b.scope);
            errdefer self.gpa.free(sc);
            try reg.bindings.append(self.gpa, .{
                .port_name = pn,
                .target_uri = tu,
                .scope = sc,
                .rights_override = b.rights_override,
            });
        }

        // Remove any prior registration with the target name
        for (self.registered.items, 0..) |existing, idx| {
            if (std.mem.eql(u8, existing.name, req.new_name)) {
                self.removeProvidersForServiceLocked(req.new_name);
                _ = self.registered.orderedRemove(idx);
                existing.deinit(self.gpa);
                break;
            }
        }

        // Register independent `[[provides]]` provider ports under `new_name`
        if (reg.manifest) |*m| {
            for (m.provides()) |*prov| {
                if (reg.is_native) {
                    const np = try kmod_abi.NativePort.init(
                        self.gpa,
                        prov.port(),
                        prov.interface,
                        prov.interface_version,
                        prov.rights,
                    );
                    errdefer np.deinit();
                    try self.addProvider(
                        prov.interface,
                        prov.interface_version,
                        req.new_name,
                        prov.port(),
                        prov.rights,
                        .{ .native_port = np },
                        false,
                    );
                } else {
                    const ch = try channel_mod.ProviderChannel.init(
                        self.gpa,
                        prov.interface,
                        prov.interface_version,
                        prov.rights,
                    );
                    errdefer ch.deinit();
                    try self.addProvider(
                        prov.interface,
                        prov.interface_version,
                        req.new_name,
                        prov.port(),
                        prov.rights,
                        .{ .wasm_channel = ch },
                        false,
                    );
                }
            }
        }

        try self.registered.append(self.gpa, reg);

        // Mirror unit metadata into UCI
        var kbuf: [128]u8 = undefined;
        if (std.fmt.bufPrint(&kbuf, "svc.{s}.module", .{req.new_name})) |k| self.kv.seed(k, reg.module_path) catch {} else |_| {}
        if (std.fmt.bufPrint(&kbuf, "svc.{s}.kind", .{req.new_name})) |k| self.kv.seed(k, @tagName(kind)) catch {} else |_| {}
        const rst_str: []const u8 = switch (restart_policy) {
            .never => "never",
            .on_failure => "on-failure",
            .always => "always",
        };
        if (std.fmt.bufPrint(&kbuf, "svc.{s}.restart", .{req.new_name})) |k| self.kv.seed(k, rst_str) catch {} else |_| {}
        if (std.fmt.bufPrint(&kbuf, "svc.{s}.enabled", .{req.new_name})) |k| self.kv.seed(k, "false") catch {} else |_| {}

        // Copy all `<source_name>.<key>` UCI config entries into `<new_name>.<key>`
        var src_pfx_buf: [96]u8 = undefined;
        if (std.fmt.bufPrint(&src_pfx_buf, "{s}.", .{req.source_name})) |src_pfx| {
            const KvPair = struct { k: []u8, v: []u8 };
            var copied: std.ArrayListUnmanaged(KvPair) = .empty;
            defer {
                for (copied.items) |pair| {
                    self.gpa.free(pair.k);
                    self.gpa.free(pair.v);
                }
                copied.deinit(self.gpa);
            }

            self.kv.rwlock.lockShared();
            var it = self.kv.entries.iterator();
            while (it.next()) |kv| {
                if (!std.mem.startsWith(u8, kv.key_ptr.*, src_pfx)) continue;
                const suffix = kv.key_ptr.*[src_pfx.len..];
                const new_k = std.fmt.allocPrint(self.gpa, "{s}.{s}", .{ req.new_name, suffix }) catch continue;
                const new_v = self.gpa.dupe(u8, kv.value_ptr.*) catch {
                    self.gpa.free(new_k);
                    continue;
                };
                copied.append(self.gpa, .{ .k = new_k, .v = new_v }) catch {
                    self.gpa.free(new_k);
                    self.gpa.free(new_v);
                };
            }
            self.kv.rwlock.unlockShared();

            for (copied.items) |pair| {
                self.kv.seed(pair.k, pair.v) catch {};
            }
        } else |_| {}

        return formatRegisteredSummaryLocked(self, reg, out_summary);
    }

    pub fn bindPort(self: *Kernel, req: upi.BindRequest, out_summary: []u8) ![]const u8 {
        self.mutex.lock();
        defer self.mutex.unlock();

        const reg = self.findRegisteredLocked(req.service_name) orelse return error.NotFound;
        const parsed_uri = manifest_mod.parseTargetUri(req.target_uri) orelse return error.InvalidArgument;
        const prov = self.resolveProviderLocked(parsed_uri.interface, req.target_uri) orelse return error.NotFound;

        var effective_rights: auth.Rights = if (req.rights_override != 0)
            auth.Rights.fromInt(req.rights_override)
        else
            prov.rights;

        if (reg.manifest) |*m| {
            const dep = m.findDepend(req.port_name) orelse return error.NotFound;
            if (dep.interface != parsed_uri.interface or dep.interface_version != prov.interface_version) {
                return error.InvalidArgument;
            }
            const desired = if (req.rights_override != 0)
                auth.Rights.intersect(auth.Rights.fromInt(req.rights_override), dep.rights)
            else
                dep.rights;
            if (!prov.rights.satisfies(desired)) {
                return error.IncompatibleCapabilities;
            }
            effective_rights = desired;
        }

        const scope_str = if (req.scope.len > 0) req.scope else "*";

        if (reg.findBinding(req.port_name)) |existing| {
            const new_uri = try self.gpa.dupe(u8, req.target_uri);
            errdefer self.gpa.free(new_uri);
            const new_scope = try self.gpa.dupe(u8, scope_str);
            self.gpa.free(existing.target_uri);
            self.gpa.free(existing.scope);
            existing.target_uri = new_uri;
            existing.scope = new_scope;
            existing.rights_override = if (req.rights_override != 0) effective_rights else null;
        } else {
            const pn = try self.gpa.dupe(u8, req.port_name);
            errdefer self.gpa.free(pn);
            const tu = try self.gpa.dupe(u8, req.target_uri);
            errdefer self.gpa.free(tu);
            const sc = try self.gpa.dupe(u8, scope_str);
            try reg.bindings.append(self.gpa, .{
                .port_name = pn,
                .target_uri = tu,
                .scope = sc,
                .rights_override = if (req.rights_override != 0) effective_rights else null,
            });
        }

        var rbuf: [16]u8 = undefined;
        return std.fmt.bufPrint(out_summary, "bound {s}.{s} -> {s} (scope={s}, rights={s})\n", .{
            req.service_name,
            req.port_name,
            req.target_uri,
            scope_str,
            effective_rights.formatShort(&rbuf),
        }) catch out_summary[0..0];
    }

    pub fn unbindPort(self: *Kernel, service_name: []const u8, port_name: []const u8) error{NotFound}!void {
        self.mutex.lock();
        defer self.mutex.unlock();
        const reg = self.findRegisteredLocked(service_name) orelse return error.NotFound;
        for (reg.bindings.items, 0..) |*b, i| {
            if (std.mem.eql(u8, b.port_name, port_name)) {
                b.deinit(self.gpa);
                _ = reg.bindings.orderedRemove(i);
                return;
            }
        }
        return error.NotFound;
    }

    /// Validates all required manifest dependencies of registered service `name`,
    /// wires all bound ports + `[[provides]]` USVC server ports + scoped UCI config,
    /// and spawns it into the kernel scheduler.
    pub fn startRegisteredService(self: *Kernel, name: []const u8) !upi.ServiceId {
        self.mutex.lock();
        const reg = self.findRegisteredLocked(name) orelse {
            self.mutex.unlock();
            return error.NotFound;
        };

        var grants_arr: [upi.max_grants]upi.CapGrant = undefined;
        var g_count: usize = 0;
        var has_uci_dep = false;

        // Temporary string buffers so slices stay valid after releasing mutex before spawnService.
        var str_arena_buf: [2048]u8 = undefined;
        var str_fba = std.heap.FixedBufferAllocator.init(&str_arena_buf);
        const sa = str_fba.allocator();

        const mod_path = try sa.dupe(u8, reg.module_path);
        const svc_name = try sa.dupe(u8, reg.name);
        const kind = reg.kind;
        const restart_policy = reg.restart_policy;

        if (reg.manifest) |*m| {
            // 1. Validate & wire every declared dependency
            for (m.depends()) |*dep| {
                const binding = reg.findBindingConst(dep.port()) orelse {
                    if (dep.required) {
                        self.mutex.unlock();
                        return error.UnboundDependency;
                    }
                    continue;
                };
                const prov = self.resolveProviderLocked(dep.interface, binding.target_uri) orelse {
                    self.mutex.unlock();
                    return error.NotFound;
                };
                const req_rights = if (binding.rights_override) |ov|
                    auth.Rights.intersect(ov, dep.rights)
                else
                    dep.rights;
                if (!prov.rights.satisfies(req_rights)) {
                    self.mutex.unlock();
                    return error.IncompatibleCapabilities;
                }
                if (g_count >= upi.max_grants) {
                    self.mutex.unlock();
                    return error.ResourceExhausted;
                }
                if (dep.interface == .uci) has_uci_dep = true;
                grants_arr[g_count] = .{
                    .interface = dep.interface,
                    .interface_version = dep.interface_version,
                    .rights = req_rights,
                    .scope = try sa.dupe(u8, binding.scope),
                    .port = try sa.dupe(u8, dep.port()),
                    .target = try sa.dupe(u8, binding.target_uri),
                };
                g_count += 1;
            }

            // 2. Wire every `[[provides]]` port as a USVC v1 server capability (Wasm)
            // or native port activation grant (native kmod)
            for (m.provides()) |*prov| {
                if (g_count >= upi.max_grants) {
                    self.mutex.unlock();
                    return error.ResourceExhausted;
                }
                grants_arr[g_count] = .{
                    .interface = .usvc,
                    .interface_version = usvc.version,
                    .rights = prov.rights,
                    .scope = "*",
                    .port = try sa.dupe(u8, prov.port()),
                    .target = try std.fmt.allocPrint(sa, "{s}/{s}", .{ reg.name, prov.port() }),
                };
                g_count += 1;
            }
        } else {
            // Manifestless registered service: wire explicit bindings directly
            for (reg.bindings.items) |*b| {
                const parsed = manifest_mod.parseTargetUri(b.target_uri) orelse continue;
                const prov = self.resolveProviderLocked(parsed.interface, b.target_uri) orelse continue;
                if (g_count >= upi.max_grants) break;
                if (parsed.interface == .uci) has_uci_dep = true;
                grants_arr[g_count] = .{
                    .interface = parsed.interface,
                    .interface_version = prov.interface_version,
                    .rights = b.rights_override orelse prov.rights,
                    .scope = try sa.dupe(u8, b.scope),
                    .port = try sa.dupe(u8, b.port_name),
                    .target = try sa.dupe(u8, b.target_uri),
                };
                g_count += 1;
            }
        }

        // 3. Always expose the service's own UCI config namespace (`<name>.`) on port `"config"`
        // if no explicit UCI port was already declared.
        if (!has_uci_dep and g_count < upi.max_grants) {
            grants_arr[g_count] = .{
                .interface = .uci,
                .interface_version = uci.version,
                .rights = auth.Rights.read_only,
                .scope = try std.fmt.allocPrint(sa, "{s}.", .{reg.name}),
                .port = "config",
                .target = "uci://default",
            };
            g_count += 1;
        }

        self.mutex.unlock();

        return self.spawnService(.{
            .kind = kind,
            .restart_policy = restart_policy,
            .fuel = 0,
            .name = svc_name,
            .module_path = mod_path,
            .grants = grants_arr[0..g_count],
        });
    }

    pub fn formatInspect(self: *Kernel, target: []const u8, out: []u8) ![]const u8 {
        if (std.mem.startsWith(u8, target, "kmod://")) {
            self.mutex.lock();
            defer self.mutex.unlock();
            const nm = self.findNativeModuleLocked(target) orelse return error.NotFound;
            return formatManifestOnly(nm.source_path, &nm.manifest, out);
        }

        if (target.len > 0 and target[0] == '/') {
            const bytes = self.readModuleFromFs(target) catch return error.NotFound;
            defer self.gpa.free(bytes);
            const toml = if (std.mem.endsWith(u8, target, ".cmod"))
                dyn_loader.extractNativeManifest(bytes)
            else
                wasm_mod.extractManifestToml(bytes);
            const raw_toml = toml orelse {
                return std.fmt.bufPrint(out, "module: {s}\n(no embedded cellaris.manifest section)\n", .{target}) catch out[0..0];
            };
            const m = manifest_mod.parse(raw_toml) catch |err| {
                return std.fmt.bufPrint(out, "module: {s}\nmanifest parse error: {s}\n", .{ target, @errorName(err) }) catch out[0..0];
            };
            return formatManifestOnly(target, &m, out);
        }

        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.findRegisteredLocked(target)) |reg| {
            return formatRegisteredSummaryLocked(self, reg, out);
        }
        if (self.findNativeModuleLocked(target)) |nm| {
            return formatManifestOnly(nm.source_path, &nm.manifest, out);
        }
        return error.NotFound;
    }

    fn formatManifestOnly(mod_path: []const u8, m: *const manifest_mod.Manifest, out: []u8) []const u8 {
        var pos: usize = 0;
        pos += (std.fmt.bufPrint(out[pos..], "Manifest: {s} ({s})\n", .{ m.id(), mod_path }) catch return out[0..pos]).len;
        if (m.description().len > 0) {
            pos += (std.fmt.bufPrint(out[pos..], "  Description: {s}\n", .{m.description()}) catch return out[0..pos]).len;
        }
        if (m.provides().len > 0) {
            pos += (std.fmt.bufPrint(out[pos..], "  Provides:\n", .{}) catch return out[0..pos]).len;
            for (m.provides()) |*p| {
                var rbuf: [16]u8 = undefined;
                pos += (std.fmt.bufPrint(out[pos..], "    - port={s} proto={s}/v{d} rights={s}\n", .{
                    p.port(), p.interface.name(), p.interface_version, p.rights.formatShort(&rbuf),
                }) catch return out[0..pos]).len;
            }
        }
        if (m.depends().len > 0) {
            pos += (std.fmt.bufPrint(out[pos..], "  Depends:\n", .{}) catch return out[0..pos]).len;
            for (m.depends()) |*d| {
                var rbuf: [16]u8 = undefined;
                pos += (std.fmt.bufPrint(out[pos..], "    - [{s}] port={s} proto={s}/v{d} rights={s}\n", .{
                    if (d.required) "required" else "optional",
                    d.port(),
                    d.interface.name(),
                    d.interface_version,
                    d.rights.formatShort(&rbuf),
                }) catch return out[0..pos]).len;
            }
        }
        return out[0..pos];
    }

    fn formatRegisteredSummaryLocked(self: *const Kernel, reg: *const RegisteredService, out: []u8) []const u8 {
        var pos: usize = 0;
        pos += (std.fmt.bufPrint(out[pos..], "Service: {s} ({s}, kind={s}, restart={s})\n", .{
            reg.name, reg.module_path, @tagName(reg.kind), @tagName(reg.restart_policy),
        }) catch return out[0..pos]).len;

        if (reg.manifest) |*m| {
            pos += (std.fmt.bufPrint(out[pos..], "  Manifest ID: {s}", .{m.id()}) catch return out[0..pos]).len;
            if (m.description().len > 0) {
                pos += (std.fmt.bufPrint(out[pos..], " — {s}", .{m.description()}) catch return out[0..pos]).len;
            }
            pos += (std.fmt.bufPrint(out[pos..], "\n", .{}) catch return out[0..pos]).len;

            if (m.provides().len > 0) {
                pos += (std.fmt.bufPrint(out[pos..], "  Provides:\n", .{}) catch return out[0..pos]).len;
                for (m.provides()) |*p| {
                    var rbuf: [16]u8 = undefined;
                    const active = self.isProviderActiveLocked(reg.name, p.port());
                    pos += (std.fmt.bufPrint(out[pos..], "    - {s}://{s}/{s} (v{d}, rights={s}, {s})\n", .{
                        p.interface.name(),
                        reg.name,
                        p.port(),
                        p.interface_version,
                        p.rights.formatShort(&rbuf),
                        if (active) "active" else "inactive",
                    }) catch return out[0..pos]).len;
                }
            }

            if (m.depends().len > 0) {
                pos += (std.fmt.bufPrint(out[pos..], "  Depends:\n", .{}) catch return out[0..pos]).len;
                for (m.depends()) |*d| {
                    var rbuf: [16]u8 = undefined;
                    if (reg.findBindingConst(d.port())) |b| {
                        pos += (std.fmt.bufPrint(out[pos..], "    - [{s}] {s} ({s}/v{d} {s}) -> {s} (scope={s})\n", .{
                            if (d.required) "req" else "opt",
                            d.port(),
                            d.interface.name(),
                            d.interface_version,
                            d.rights.formatShort(&rbuf),
                            b.target_uri,
                            b.scope,
                        }) catch return out[0..pos]).len;
                    } else {
                        pos += (std.fmt.bufPrint(out[pos..], "    - [{s}] {s} ({s}/v{d} {s}) -> UNBOUND{s}\n", .{
                            if (d.required) "req" else "opt",
                            d.port(),
                            d.interface.name(),
                            d.interface_version,
                            d.rights.formatShort(&rbuf),
                            if (d.required) " (bind required!)" else "",
                        }) catch return out[0..pos]).len;
                    }
                }
            }
        } else {
            pos += (std.fmt.bufPrint(out[pos..], "  (no embedded manifest; {d} manual bindings)\n", .{reg.bindings.items.len}) catch return out[0..pos]).len;
            for (reg.bindings.items) |*b| {
                pos += (std.fmt.bufPrint(out[pos..], "    - {s} -> {s} (scope={s})\n", .{ b.port_name, b.target_uri, b.scope }) catch return out[0..pos]).len;
            }
        }
        return out[0..pos];
    }

    pub fn formatProviders(self: *Kernel, out: []u8) ![]const u8 {
        self.mutex.lock();
        defer self.mutex.unlock();

        var pos: usize = 0;
        pos += (std.fmt.bufPrint(out[pos..], "URI                          VER  DEF  STATE     RIGHTS  KIND\n", .{}) catch return out[0..pos]).len;
        for (self.providers.items) |p| {
            var uri_buf: [96]u8 = undefined;
            const uri = if (std.mem.eql(u8, p.port_name, "default"))
                std.fmt.bufPrint(&uri_buf, "{s}://{s}", .{ p.interface.name(), p.provider_name }) catch continue
            else
                std.fmt.bufPrint(&uri_buf, "{s}://{s}/{s}", .{ p.interface.name(), p.provider_name, p.port_name }) catch continue;

            const idx = @intFromEnum(p.interface);
            const is_def = idx < self.default_providers.len and self.default_providers[idx] == p;
            const state_str: []const u8 = switch (p.target) {
                .wasm_channel => |ch| if (ch.isActive()) "active" else "stopped",
                .native_port => |np| if (np.isActive()) "active" else "stopped",
                else => "active",
            };
            const kind_str: []const u8 = switch (p.target) {
                .builtin_ramfs => "ramfs",
                .builtin_kv => "kvconfig",
                .builtin_net => "netd",
                .builtin_upi => "kernel",
                .builtin_uconi => "console",
                .wasm_channel => "wasm-ipc",
                .native_port => "native-kmod",
            };
            var rbuf: [16]u8 = undefined;
            pos += (std.fmt.bufPrint(out[pos..], "{s:<28} v{d:<3} {s:<4} {s:<9} {s:<7} {s}\n", .{
                uri,
                p.interface_version,
                if (is_def) "*" else "-",
                state_str,
                p.rights.formatShort(&rbuf),
                kind_str,
            }) catch return out[0..pos]).len;
        }
        return out[0..pos];
    }

    // -------------------------------------------------------------------------
    // Single-Loop Service Stepper (start -> stepOnce -> restart/finish)
    // -------------------------------------------------------------------------

    fn stepSingleService(self: *Kernel, rec: *ServiceRecord) bool {
        if (rec.stop_requested.load(.acquire)) {
            const want_restart = rec.restart_requested.swap(false, .acq_rel);
            if (rec.runtime) |rt| {
                const instr = if (rt.has_inst) rt.inst.instructions_executed else rec.instructions;
                const goro = if (rt.sched) |s| s.goroutines_spawned else rec.goroutines;
                rec.peak_mem_bytes = @max(rec.peak_mem_bytes, rt.quota.peak());
                rt.deinit(self);
                rec.runtime = null;
                if (want_restart) {
                    rec.stop_requested.store(false, .release);
                    rec.logLine("[kernel] service restarted via UPI.RESTART");
                    self.mutex.lock();
                    rec.restarts += 1;
                    rec.instructions = instr;
                    rec.goroutines = goro;
                    rec.state = .starting;
                    self.mutex.unlock();
                } else {
                    self.finishService(rec, .killed, -15, instr, goro);
                }
            } else if (want_restart) {
                rec.stop_requested.store(false, .release);
                rec.logLine("[kernel] service restarted via UPI.RESTART");
                self.mutex.lock();
                rec.restarts += 1;
                rec.state = .starting;
                self.mutex.unlock();
            } else if (!rec.state.isTerminal()) {
                self.finishService(rec, .killed, -15, rec.instructions, rec.goroutines);
            }
            return true;
        }

        // Phase A: Launch new attempt if `.starting`
        if (rec.runtime == null) {
            const init_res = self.initServiceRuntime(rec);
            switch (init_res) {
                .ok => |rt| {
                    rec.runtime = rt;
                    self.mutex.lock();
                    rec.peak_mem_bytes = @max(rec.peak_mem_bytes, rt.quota.peak());
                    rec.state = .running;
                    self.mutex.unlock();
                    return true;
                },
                .failed => |code| {
                    self.finishService(rec, .failed, code, rec.instructions, rec.goroutines);
                    return true;
                },
            }
        }

        // Phase B: Advance running service
        const rt = rec.runtime.?;
        if (rt.is_native) {
            var progressed = false;
            if (rt.native_mod) |nm| {
                if (nm.desc.step) |step_fn| {
                    if (rt.native_instance) |inst| {
                        progressed = step_fn(inst) != 0;
                    }
                }
            }
            self.mutex.lock();
            rec.peak_mem_bytes = @max(rec.peak_mem_bytes, rt.quota.peak());
            self.mutex.unlock();
            return progressed;
        }

        const sched = rt.sched.?;
        const step_res = sched.stepOnce();

        // Update live telemetry snapshot for `UPI.LIST` / `UPI.INFO`
        self.mutex.lock();
        rec.instructions = rt.inst.instructions_executed;
        rec.goroutines = sched.goroutines_spawned;
        rec.peak_mem_bytes = @max(rec.peak_mem_bytes, rt.quota.peak());
        self.mutex.unlock();

        const outcome = step_res catch |err| {
            const instr = rt.inst.instructions_executed;
            const goro = sched.goroutines_spawned;
            rec.peak_mem_bytes = @max(rec.peak_mem_bytes, rt.quota.peak());
            rt.deinit(self);
            rec.runtime = null;

            if (err == error.Stopped or rec.stop_requested.load(.acquire)) {
                self.finishService(rec, .killed, -15, instr, goro);
                return true;
            }

            var buf: [96]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "[kernel] service trapped: {s}", .{@errorName(err)}) catch "[kernel] trapped";
            rec.logLine(msg);
            self.handleAttemptFinished(rec, true, -6, instr, goro);
            return true;
        };

        switch (outcome) {
            .progressed => return true,
            .idle_timer_ms, .idle_external => return false,
            .exited => |stats| {
                rec.peak_mem_bytes = @max(rec.peak_mem_bytes, rt.quota.peak());
                rt.deinit(self);
                rec.runtime = null;
                self.handleAttemptFinished(
                    rec,
                    false,
                    stats.exit_code,
                    stats.instructions_executed,
                    stats.goroutines_spawned,
                );
                return true;
            },
        }
    }

    fn handleAttemptFinished(
        self: *Kernel,
        rec: *ServiceRecord,
        trapped: bool,
        exit_code: i32,
        instructions: u64,
        goroutines: u32,
    ) void {
        if (rec.stop_requested.load(.acquire)) {
            self.finishService(rec, .killed, -15, instructions, goroutines);
            return;
        }
        const failed = trapped or exit_code != 0;
        const should_restart = rec.kind == .daemon and
            rec.restarts < self.options.max_restarts and
            (rec.restart_policy == .always or (rec.restart_policy == .on_failure and failed));

        if (should_restart) {
            rec.restarts += 1;
            rec.logLine("[kernel] restarting supervised daemon service...");
            self.mutex.lock();
            rec.state = .starting;
            self.mutex.unlock();
            return;
        }

        const final_state: upi.ServiceState = if (failed) .failed else .exited;
        self.finishService(rec, final_state, exit_code, instructions, goroutines);
    }

    const InitRuntimeResult = union(enum) {
        ok: *ServiceRuntime,
        failed: i32,
    };

    fn initServiceRuntime(self: *Kernel, rec: *ServiceRecord) InitRuntimeResult {
        // Check whether this service is backed by a loaded native kernel module (`kmod://` or `.cmod`).
        self.mutex.lock();
        const native_mod_opt = self.findNativeModuleLocked(rec.module_path);
        if (native_mod_opt) |nm| nm.refcount += 1;
        self.mutex.unlock();

        const rt = self.gpa.create(ServiceRuntime) catch {
            if (native_mod_opt) |nm| {
                self.mutex.lock();
                if (nm.refcount > 0) nm.refcount -= 1;
                self.mutex.unlock();
            }
            return .{ .failed = -3 };
        };
        rt.* = .{
            .quota = quota_mod.QuotaAllocator.init(self.gpa, self.options.default_service_mem_limit),
            .is_native = native_mod_opt != null,
            .native_mod = native_mod_opt,
        };

        const svc_gpa = rt.quota.allocator();

        if (!rt.is_native) {
            const wasm_bytes = self.readModuleFromFs(rec.module_path) catch {
                rec.logLine("[kernel] failed to read module from UFSI");
                rt.deinit(self);
                return .{ .failed = -1 };
            };
            defer self.gpa.free(wasm_bytes);

            // Strict load-time verification (rejects WASI / env / malformed modules).
            rt.mod = wasm_mod.parseAndVerify(svc_gpa, wasm_bytes, .{}) catch |err| {
                var buf: [128]u8 = undefined;
                const msg = std.fmt.bufPrint(&buf, "[kernel] rejected module: {s}", .{@errorName(err)}) catch "[kernel] rejected module";
                rec.logLine(msg);
                rt.deinit(self);
                return .{ .failed = -2 };
            };
            rt.has_mod = true;
        }

        rt.host_env = exec_host.Host.init(svc_gpa, .{
            .log_enabled = true,
            .log_max_bytes = 0, // Kernel stores logs in `rec.log_buf` via `log_sink`
            .log_sink = .{ .ctx = rec, .writeFn = ServiceRecord.appendLog },
        });
        rt.has_host = true;

        for (rec.grants) |g| {
            const tok_id = self.next_token_id.fetchAdd(1, .monotonic);
            const port_name = if (g.port.len > 0) g.port else manifest_mod.default_port_name;

            // Provider server port (`[[provides]]`)
            if (g.interface == .usvc) {
                if (rt.is_native) {
                    // Collect native port to activate once native `create()` succeeds
                    self.mutex.lock();
                    const np_opt = self.findNativePortLocked(rec.name, port_name);
                    self.mutex.unlock();
                    const np = np_opt orelse {
                        rec.logLine("[kernel] missing native provider port");
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    rt.provided_native_ports.append(self.gpa, np) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    continue;
                }

                self.mutex.lock();
                const ch = self.findProviderChannelLocked(rec.name, port_name);
                self.mutex.unlock();
                const channel = ch orelse {
                    rec.logLine("[kernel] missing provider channel for USVC port");
                    rt.deinit(self);
                    return .{ .failed = -3 };
                };
                channel.activate();
                rt.provided_channels.append(self.gpa, channel) catch {
                    channel.deactivate();
                    rt.deinit(self);
                    return .{ .failed = -3 };
                };
                _ = rt.host_env.grantCapability(.{
                    .interface = usvc.interface_id,
                    .interface_version = usvc.version,
                    .port = port_name,
                    .target = .{ .async_local = channel.serverEndpoint() },
                }) catch {
                    rt.deinit(self);
                    return .{ .failed = -3 };
                };
                continue;
            }

            const prov = self.resolveProvider(g.interface, g.target) orelse {
                // Skip unavailable optional host net on bare-metal
                if (g.interface == .uni and comptime !pal.has_host_net) continue;
                rec.logLine("[kernel] failed to resolve provider for grant");
                rt.deinit(self);
                return .{ .failed = -3 };
            };

            const eff_rights = auth.Rights.intersect(g.rights, prov.rights);
            const tok = auth.mintToken(&self.cluster_key, .{
                .token_id = tok_id,
                .interface = g.interface,
                .interface_version = g.interface_version,
                .subject = rec.name,
                .scope = g.scope,
                .rights = eff_rights,
            }) catch {
                rt.deinit(self);
                return .{ .failed = -3 };
            };
            const p = auth.verifyToken(&self.cluster_key, &tok, g.interface, g.interface_version, 0) catch {
                rt.deinit(self);
                return .{ .failed = -3 };
            };

            switch (prov.target) {
                .builtin_ramfs => |target_fs| {
                    const fb = self.gpa.create(FsBinding) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    fb.ctx = .{ .fs = target_fs };
                    target_fs.initSession(&fb.ctx.session);
                    target_fs.onAuthenticated(&fb.ctx.session, p);
                    fb.ep = exec_host.LocalEndpoint.init(svc_gpa, &fb.ctx, LocalFsCtx.dispatch, 32) catch {
                        target_fs.deinitSession(&fb.ctx.session);
                        self.gpa.destroy(fb);
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    rt.fs_bindings.append(self.gpa, fb) catch {
                        fb.ep.deinit();
                        target_fs.deinitSession(&fb.ctx.session);
                        self.gpa.destroy(fb);
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    _ = rt.host_env.grantCapability(.{
                        .interface = g.interface,
                        .interface_version = g.interface_version,
                        .port = port_name,
                        .target = .{ .local = &fb.ep },
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                },
                .builtin_kv => {
                    const kb = self.gpa.create(KvBinding) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    kb.ctx = .{ .store = &self.kv };
                    self.kv.initSession(&kb.ctx.session);
                    self.kv.onAuthenticated(&kb.ctx.session, p);
                    kb.ep = exec_host.LocalEndpoint.init(svc_gpa, &kb.ctx, LocalKvCtx.dispatch, 32) catch {
                        self.kv.deinitSession(&kb.ctx.session);
                        self.gpa.destroy(kb);
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    rt.kv_bindings.append(self.gpa, kb) catch {
                        kb.ep.deinit();
                        self.kv.deinitSession(&kb.ctx.session);
                        self.gpa.destroy(kb);
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    _ = rt.host_env.grantCapability(.{
                        .interface = g.interface,
                        .interface_version = g.interface_version,
                        .port = port_name,
                        .target = .{ .local = &kb.ep },
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                },
                .builtin_net => {
                    if (comptime pal.has_host_net) {
                        const io = self.host_io orelse continue;
                        const ns = netd.NetService.init(svc_gpa, io, .{
                            .principal = p,
                            .require_auth = true,
                            .bound_port_sink = &rec.bound_port,
                        }) catch {
                            rt.deinit(self);
                            return .{ .failed = -3 };
                        };
                        rt.net_bindings.append(self.gpa, ns) catch {
                            ns.deinit();
                            rt.deinit(self);
                            return .{ .failed = -3 };
                        };
                        _ = rt.host_env.grantCapability(.{
                            .interface = g.interface,
                            .interface_version = g.interface_version,
                            .port = port_name,
                            .target = .{ .async_local = ns.asyncEndpoint() },
                        }) catch {
                            rt.deinit(self);
                            return .{ .failed = -3 };
                        };
                    }
                },
                .builtin_upi => {
                    if (rt.upi_sess != null) continue;
                    rt.upi_sess = self.openUpiSession(p) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    _ = rt.host_env.grantCapability(.{
                        .interface = g.interface,
                        .interface_version = g.interface_version,
                        .port = port_name,
                        .target = .{ .async_local = rt.upi_sess.?.asyncEndpoint() },
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                },
                .builtin_uconi => {
                    if (rt.con_sess != null) continue;
                    const con = self.options.console orelse continue;
                    rt.con_sess = con.openSession(p) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    _ = rt.host_env.grantCapability(.{
                        .interface = g.interface,
                        .interface_version = g.interface_version,
                        .port = port_name,
                        .target = .{ .async_local = rt.con_sess.?.asyncEndpoint() },
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                },
                .wasm_channel => |ch| {
                    const cs = ch.openConsumerSession(self.gpa, p) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    rt.consumer_sessions.append(self.gpa, cs) catch {
                        cs.deinit();
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    _ = rt.host_env.grantCapability(.{
                        .interface = g.interface,
                        .interface_version = g.interface_version,
                        .port = port_name,
                        .target = .{ .async_local = cs.asyncEndpoint() },
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                },
                .native_port => |np| {
                    const ncs = np.openConsumerSession(self.gpa, p) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    rt.native_consumer_sessions.append(self.gpa, ncs) catch {
                        ncs.deinit();
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    _ = rt.host_env.grantCapability(.{
                        .interface = g.interface,
                        .interface_version = g.interface_version,
                        .port = port_name,
                        .target = .{ .async_local = ncs.asyncEndpoint() },
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                },
            }
        }

        // Native kernel module startup path
        if (rt.is_native) {
            const nm = rt.native_mod.?;
            rt.native_bridge.init(
                &rt.quota,
                &rt.host_env,
                self.clock(),
                .{ .ctx = rec, .writeFn = ServiceRecord.appendLog },
            );
            const inst = nm.desc.create(&rt.native_bridge.api) orelse {
                rec.logLine("[kernel] native module create() returned NULL");
                rt.deinit(self);
                return .{ .failed = -4 };
            };
            rt.native_instance = inst;
            for (rt.provided_native_ports.items) |np| {
                np.activate(nm.desc, inst);
            }
            return .{ .ok = rt };
        }

        rt.inst = wasm_vm.Instance.init(svc_gpa, &rt.mod, &rt.host_env, .{
            .fuel = rec.fuel,
            .max_memory_pages = self.options.default_max_memory_pages,
        }) catch |err| {
            var buf: [96]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "[kernel] instance init failed: {s}", .{@errorName(err)}) catch "[kernel] init failed";
            rec.logLine(msg);
            rt.deinit(self);
            return .{ .failed = -4 };
        };
        rt.has_inst = true;

        rt.sched = scheduler.Scheduler.init(svc_gpa, &rt.inst, &rt.host_env, .{
            .quantum = self.options.default_quantum,
            .virtual_clock = self.options.virtual_clock,
            .clock = self.clock(),
            .io = self.host_io,
            .stop_flag = &rec.stop_requested,
        }) catch {
            rt.deinit(self);
            return .{ .failed = -5 };
        };

        rt.sched.?.startMain() catch |err| {
            var buf: [96]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "[kernel] startMain failed: {s}", .{@errorName(err)}) catch "[kernel] startMain failed";
            rec.logLine(msg);
            rt.deinit(self);
            return .{ .failed = -6 };
        };

        return .{ .ok = rt };
    }

    fn finishService(
        self: *Kernel,
        rec: *ServiceRecord,
        state: upi.ServiceState,
        exit_code: i32,
        instructions: u64,
        goroutines: u32,
    ) void {
        self.mutex.lock();
        rec.state = state;
        rec.exit_code = exit_code;
        rec.instructions = instructions;
        rec.goroutines = goroutines;
        self.mutex.unlock();
    }
};
