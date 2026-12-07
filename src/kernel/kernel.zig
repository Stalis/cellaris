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
const ramfs = @import("../services/ramfs/ramfs.zig");
const kvconfig = @import("../services/kvconfig/kvconfig.zig");
const netd = if (pal.has_host_net) @import("../services/netd/netd.zig") else struct {};
const uconi_srv = @import("../services/uconi/uconi.zig");
const exec_host = @import("../exec/host.zig");
const scheduler = @import("../exec/scheduler.zig");
const wasm_mod = @import("../exec/wasm/module.zig");
const wasm_vm = @import("../exec/wasm/vm.zig");
const quota_mod = @import("quota.zig");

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
};

const LocalFsCtx = struct {
    fs: *ramfs.RamFs,
    session: ramfs.SessionState = undefined,

    fn dispatch(ptr: *anyopaque, op: u16, payload: []const u8, out: []u8) wire.DispatchResult {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        return self.fs.handle(&self.session, op, payload, out);
    }
};

const LocalKvCtx = struct {
    store: *kvconfig.KvConfig,
    session: kvconfig.SessionState = undefined,

    fn dispatch(ptr: *anyopaque, op: u16, payload: []const u8, out: []u8) wire.DispatchResult {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        return self.store.handle(&self.session, op, payload, out);
    }
};

/// Live execution state for a single running Wasm service attempt.
/// Heap-allocated so internal pointers (`&quota`, `&host_env`, `&fs_ctx`, `&mod`, `&inst`) stay stable.
const ServiceRuntime = struct {
    quota: quota_mod.QuotaAllocator,
    has_mod: bool = false,
    mod: wasm_mod.Module = undefined,
    has_host: bool = false,
    host_env: exec_host.Host = undefined,

    fs_ctx: ?LocalFsCtx = null,
    fs_ep: ?exec_host.LocalEndpoint = null,
    kv_ctx: ?LocalKvCtx = null,
    kv_ep: ?exec_host.LocalEndpoint = null,
    net_srv: if (pal.has_host_net) ?*netd.NetService else void = if (pal.has_host_net) null else {},
    upi_sess: ?*UpiSession = null,
    con_sess: ?*uconi_srv.ConsoleSession = null,

    has_inst: bool = false,
    inst: wasm_vm.Instance = undefined,
    sched: ?*scheduler.Scheduler = null,

    fn deinit(rt: *ServiceRuntime, kern: *Kernel) void {
        if (rt.sched) |s| s.deinit();
        if (rt.has_inst) rt.inst.deinit();
        if (rt.con_sess) |cs| cs.deinit();
        if (rt.upi_sess) |us| us.deinit();
        if (comptime pal.has_host_net) {
            if (rt.net_srv) |ns| ns.deinit();
        }
        if (rt.kv_ep) |*ep| ep.deinit();
        if (rt.kv_ctx) |*c| kern.kv.deinitSession(&c.session);
        if (rt.fs_ep) |*ep| ep.deinit();
        if (rt.fs_ctx) |*c| kern.fs.deinitSession(&c.session);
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
        for (self.grants) |g| self.gpa.free(g.scope);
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
        }
        return op_id;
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

    mutex: pal.Mutex = .init,
    step_mutex: pal.Mutex = .init,
    services: std.ArrayListUnmanaged(*ServiceRecord) = .empty,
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

    /// Registers a new managed Wasm service (`.oneshot` or `.daemon`) in `.starting` state.
    /// Execution begins on the next `Kernel.step()`.
    pub fn spawnService(self: *Kernel, req: upi.SpawnRequest) !upi.ServiceId {
        if (req.kind == .kernel or !auth.validSubject(req.name) or !ufsi.validPath(req.module_path)) {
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
            for (grants[0..filled]) |g| self.gpa.free(g.scope);
            self.gpa.free(grants);
        }
        for (req.grants, 0..) |g, i| {
            grants[i] = .{
                .interface = g.interface,
                .interface_version = g.interface_version,
                .rights = g.rights,
                .scope = try self.gpa.dupe(u8, g.scope),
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

    fn copyKvDirect(self: *Kernel, key: []const u8, out: []u8) ?[]const u8 {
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

        // Phase B: Advance running service by ONE goroutine quantum
        const rt = rec.runtime.?;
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
        const wasm_bytes = self.readModuleFromFs(rec.module_path) catch {
            rec.logLine("[kernel] failed to read module from UFSI");
            return .{ .failed = -1 };
        };
        defer self.gpa.free(wasm_bytes);

        const rt = self.gpa.create(ServiceRuntime) catch return .{ .failed = -3 };
        rt.* = .{
            .quota = quota_mod.QuotaAllocator.init(self.gpa, self.options.default_service_mem_limit),
        };

        const svc_gpa = rt.quota.allocator();

        // Strict load-time verification (rejects WASI / env / malformed modules).
        rt.mod = wasm_mod.parseAndVerify(svc_gpa, wasm_bytes, .{}) catch |err| {
            var buf: [128]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "[kernel] rejected module: {s}", .{@errorName(err)}) catch "[kernel] rejected module";
            rec.logLine(msg);
            rt.deinit(self);
            return .{ .failed = -2 };
        };
        rt.has_mod = true;

        rt.host_env = exec_host.Host.init(svc_gpa, .{
            .log_enabled = true,
            .log_max_bytes = 0, // Kernel stores logs in `rec.log_buf` via `log_sink`
            .log_sink = .{ .ctx = rec, .writeFn = ServiceRecord.appendLog },
        });
        rt.has_host = true;

        for (rec.grants) |g| {
            const tok_id = self.next_token_id.fetchAdd(1, .monotonic);
            switch (g.interface) {
                .ufsi => {
                    if (rt.fs_ctx != null) continue;
                    const tok = auth.mintToken(&self.cluster_key, .{
                        .token_id = tok_id,
                        .interface = ufsi.interface_id,
                        .interface_version = ufsi.version,
                        .subject = rec.name,
                        .scope = g.scope,
                        .rights = g.rights,
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    const p = auth.verifyToken(&self.cluster_key, &tok, ufsi.interface_id, ufsi.version, 0) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    rt.fs_ctx = .{ .fs = &self.fs };
                    self.fs.initSession(&rt.fs_ctx.?.session);
                    self.fs.onAuthenticated(&rt.fs_ctx.?.session, p);
                    rt.fs_ep = exec_host.LocalEndpoint.init(svc_gpa, &rt.fs_ctx.?, LocalFsCtx.dispatch, 32) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    _ = rt.host_env.grantCapability(.{
                        .interface = ufsi.interface_id,
                        .interface_version = ufsi.version,
                        .target = .{ .local = &rt.fs_ep.? },
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                },
                .uci => {
                    if (rt.kv_ctx != null) continue;
                    const tok = auth.mintToken(&self.cluster_key, .{
                        .token_id = tok_id,
                        .interface = uci.interface_id,
                        .interface_version = uci.version,
                        .subject = rec.name,
                        .scope = g.scope,
                        .rights = g.rights,
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    const p = auth.verifyToken(&self.cluster_key, &tok, uci.interface_id, uci.version, 0) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    rt.kv_ctx = .{ .store = &self.kv };
                    self.kv.initSession(&rt.kv_ctx.?.session);
                    self.kv.onAuthenticated(&rt.kv_ctx.?.session, p);
                    rt.kv_ep = exec_host.LocalEndpoint.init(svc_gpa, &rt.kv_ctx.?, LocalKvCtx.dispatch, 32) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    _ = rt.host_env.grantCapability(.{
                        .interface = uci.interface_id,
                        .interface_version = uci.version,
                        .target = .{ .local = &rt.kv_ep.? },
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                },
                .uni => {
                    if (comptime pal.has_host_net) {
                        if (rt.net_srv != null) continue;
                        const io = self.host_io orelse continue;
                        const tok = auth.mintToken(&self.cluster_key, .{
                            .token_id = tok_id,
                            .interface = uni.interface_id,
                            .interface_version = uni.version,
                            .subject = rec.name,
                            .scope = g.scope,
                            .rights = g.rights,
                        }) catch {
                            rt.deinit(self);
                            return .{ .failed = -3 };
                        };
                        const p = auth.verifyToken(&self.cluster_key, &tok, uni.interface_id, uni.version, 0) catch {
                            rt.deinit(self);
                            return .{ .failed = -3 };
                        };
                        rt.net_srv = netd.NetService.init(svc_gpa, io, .{
                            .principal = p,
                            .require_auth = true,
                            .bound_port_sink = &rec.bound_port,
                        }) catch {
                            rt.deinit(self);
                            return .{ .failed = -3 };
                        };
                        _ = rt.host_env.grantCapability(.{
                            .interface = uni.interface_id,
                            .interface_version = uni.version,
                            .target = .{ .async_local = rt.net_srv.?.asyncEndpoint() },
                        }) catch {
                            rt.deinit(self);
                            return .{ .failed = -3 };
                        };
                    }
                },
                .upi => {
                    if (rt.upi_sess != null) continue;
                    const tok = auth.mintToken(&self.cluster_key, .{
                        .token_id = tok_id,
                        .interface = upi.interface_id,
                        .interface_version = upi.version,
                        .subject = rec.name,
                        .scope = g.scope,
                        .rights = g.rights,
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    const p = auth.verifyToken(&self.cluster_key, &tok, upi.interface_id, upi.version, 0) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    rt.upi_sess = self.openUpiSession(p) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    _ = rt.host_env.grantCapability(.{
                        .interface = upi.interface_id,
                        .interface_version = upi.version,
                        .target = .{ .async_local = rt.upi_sess.?.asyncEndpoint() },
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                },
                .uconi => {
                    if (rt.con_sess != null) continue;
                    const con = self.options.console orelse continue;
                    const tok = auth.mintToken(&self.cluster_key, .{
                        .token_id = tok_id,
                        .interface = uconi.interface_id,
                        .interface_version = uconi.version,
                        .subject = rec.name,
                        .scope = g.scope,
                        .rights = g.rights,
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    const p = auth.verifyToken(&self.cluster_key, &tok, uconi.interface_id, uconi.version, 0) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    rt.con_sess = con.openSession(p) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                    _ = rt.host_env.grantCapability(.{
                        .interface = uconi.interface_id,
                        .interface_version = uconi.version,
                        .target = .{ .async_local = rt.con_sess.?.asyncEndpoint() },
                    }) catch {
                        rt.deinit(self);
                        return .{ .failed = -3 };
                    };
                },
                else => {},
            }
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
