//! DSOS Kernel Core — Unified Service & Process Manager.
//!
//! There is NO separate initd/systemd in DSOS: the kernel itself owns the
//! service registry, capability minting, built-in system facilities (UFSI,
//! UCI, UNI, UPI), and the lifecycle/supervision of every process.
//!
//! Every process IS a service:
//!   * `.kernel`  — built-in kernel facility (IDs 1..4: UFSI, UCI, UNI, UPI)
//!   * `.oneshot` — runs a verified Wasm module to completion and exits
//!   * `.daemon`  — long-lived Wasm service with unlimited fuel & optional
//!                  restart supervision (`never`, `on_failure`, `always`)
//!
//! Managed services interact with the kernel and each other strictly through
//! signed HMAC capabilities and the standard `"dsos"` Host ABI.
const std = @import("std");
const Io = std.Io;
const wire = @import("../protocols/core/wire.zig");
const auth = @import("../protocols/core/auth.zig");
const ufsi = @import("../protocols/ufsi/v1.zig");
const uti = @import("../protocols/uti/v1.zig");
const uni = @import("../protocols/uni/v1.zig");
const uci = @import("../protocols/uci/v1.zig");
const upi = @import("../protocols/upi/v1.zig");
const uconi = @import("../protocols/uconi/v1.zig");
const client_rt = @import("../runtime/client.zig");
const ramfs = @import("../services/ramfs/ramfs.zig");
const kvconfig = @import("../services/kvconfig/kvconfig.zig");
const netd = @import("../services/netd/netd.zig");
const uconi_srv = @import("../services/uconi/uconi.zig");
const exec_host = @import("../exec/host.zig");
const scheduler = @import("../exec/scheduler.zig");
const wasm_mod = @import("../exec/wasm/module.zig");
const wasm_vm = @import("../exec/wasm/vm.zig");

pub const KernelOptions = struct {
    /// Master HMAC secret for internal kernel capability minting.
    cluster_secret: []const u8 = "dsos-kernel-master-secret",
    default_quantum: u64 = 4096,
    default_oneshot_fuel: u64 = 50_000_000,
    max_services: usize = 256,
    max_restarts: u32 = 3,
    max_log_bytes: usize = 64 * 1024,
    virtual_clock: bool = true,
    /// Optional console service backing `InterfaceId.uconi` (e.g. stdio or scripted memory console).
    console: ?*uconi_srv.ConsoleService = null,
};

const OwnedGrant = struct {
    interface: wire.InterfaceId,
    interface_version: u16,
    rights: auth.Rights,
    scope: []u8,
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

    stop_requested: std.atomic.Value(bool) = .init(false),
    bound_port: std.atomic.Value(u16) = .init(0),

    io: Io,
    gpa: std.mem.Allocator,
    max_log_bytes: usize,
    log_mutex: Io.Mutex = .init,
    log_buf: std.ArrayListUnmanaged(u8) = .empty,

    fn deinit(self: *ServiceRecord) void {
        self.gpa.free(self.name);
        self.gpa.free(self.module_path);
        for (self.grants) |g| self.gpa.free(g.scope);
        self.gpa.free(self.grants);
        self.log_buf.deinit(self.gpa);
        self.gpa.destroy(self);
    }

    fn appendLog(ctx: *anyopaque, msg: []const u8) void {
        const self: *ServiceRecord = @ptrCast(@alignCast(ctx));
        self.log_mutex.lockUncancelable(self.io);
        defer self.log_mutex.unlock(self.io);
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
    mutex: Io.Mutex = .init,
    ops: []UpiOpSlot,
    next_seq: u64 = 1,
    done_counter: u64 = 0,

    pub fn deinit(self: *UpiSession) void {
        for (self.ops) |*op| {
            if (op.payload.len > 0) self.gpa.free(op.payload);
        }
        self.gpa.free(self.ops);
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

    fn submitCb(ctx: *anyopaque, opcode: u16, payload: []const u8) client_rt.SubmitError!wire.OperationId {
        const self: *UpiSession = @ptrCast(@alignCast(ctx));
        return self.handleSubmit(opcode, payload);
    }

    fn pollCb(ctx: *anyopaque, id: wire.OperationId) ?exec_host.PollState {
        const self: *UpiSession = @ptrCast(@alignCast(ctx));
        self.mutex.lockUncancelable(self.kernel.io);
        defer self.mutex.unlock(self.kernel.io);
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
        self.mutex.lockUncancelable(self.kernel.io);
        defer self.mutex.unlock(self.kernel.io);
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
                const out: client_rt.Outcome = .{ .completed = .{ .payload = slot.payload } };
                slot.payload = &.{};
                slot.* = .{};
                return .{ .ready = out };
            },
            .failed => {
                const out: client_rt.Outcome = .{ .failed = .{ .code = slot.code, .accepted = true } };
                slot.* = .{};
                return .{ .ready = out };
            },
            else => return .{ .err = .unknown_operation },
        }
    }

    fn tryWaitAnyCb(ctx: *anyopaque) exec_host.TryWaitAnyResult {
        const self: *UpiSession = @ptrCast(@alignCast(ctx));
        self.mutex.lockUncancelable(self.kernel.io);
        defer self.mutex.unlock(self.kernel.io);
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
        self.mutex.lockUncancelable(self.kernel.io);
        defer self.mutex.unlock(self.kernel.io);
        const slot = self.lookupOpLocked(id) orelse return;
        if (slot.payload.len > 0) self.gpa.free(slot.payload);
        slot.* = .{};
    }

    fn allocOpLocked(self: *UpiSession) client_rt.SubmitError!*UpiOpSlot {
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

    fn handleSubmit(self: *UpiSession, opcode: u16, payload: []const u8) client_rt.SubmitError!wire.OperationId {
        if (payload.len > wire.max_payload_len) return error.PayloadTooLarge;
        self.mutex.lockUncancelable(self.kernel.io);
        defer self.mutex.unlock(self.kernel.io);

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
                var out_buf: [wire.max_payload_len]u8 = undefined;
                const bytes = self.kernel.encodeServiceList(&out_buf) catch {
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
                var out_buf: [1024]u8 = undefined;
                const bytes = self.kernel.encodeServiceInfo(r.id, &out_buf) catch |err| {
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
                var out_buf: [upi.max_logs_chunk + 16]u8 = undefined;
                const bytes = self.kernel.encodeServiceLogs(r.id, r.offset, r.max_len, &out_buf) catch |err| {
                    self.failOpLocked(slot, if (err == error.NotFound) .not_found else .internal_error);
                    return op_id;
                };
                self.completeOpLocked(slot, bytes);
            },
        }
        return op_id;
    }
};

pub const Kernel = struct {
    gpa: std.mem.Allocator,
    io: Io,
    options: KernelOptions,
    cluster_key: [auth.key_len]u8,

    // Built-in kernel system services
    fs: ramfs.RamFs,
    kv: kvconfig.KvConfig,

    mutex: Io.Mutex = .init,
    cond: Io.Condition = .init,
    services: std.ArrayListUnmanaged(*ServiceRecord) = .empty,
    next_service_id: upi.ServiceId = 1,
    next_token_id: std.atomic.Value(u64) = .init(1),
    service_group: Io.Group = .init,
    shutting_down: std.atomic.Value(bool) = .init(false),

    pub fn init(gpa: std.mem.Allocator, io: Io, options: KernelOptions) !*Kernel {
        const k = try gpa.create(Kernel);
        errdefer gpa.destroy(k);

        k.* = .{
            .gpa = gpa,
            .io = io,
            .options = options,
            .cluster_key = auth.deriveKey(options.cluster_secret),
            .fs = ramfs.RamFs.init(gpa, io, .{}),
            .kv = kvconfig.KvConfig.init(gpa, io, .{}),
        };
        errdefer {
            k.fs.deinit();
            k.kv.deinit();
        }

        // Register built-in kernel services (IDs 1..5) in the unified service table
        try k.registerKernelBuiltin("kernel.ufsi", "builtin://ramfs");
        try k.registerKernelBuiltin("kernel.uci", "builtin://kvconfig");
        try k.registerKernelBuiltin("kernel.uni", "builtin://netd");
        try k.registerKernelBuiltin("kernel.upi", "builtin://kernel");
        try k.registerKernelBuiltin("kernel.uconi", "builtin://console");
        return k;
    }

    pub fn deinit(self: *Kernel) void {
        self.shutdown();
        for (self.services.items) |rec| rec.deinit();
        self.services.deinit(self.gpa);
        self.fs.deinit();
        self.kv.deinit();
        self.gpa.destroy(self);
    }

    /// Signals all managed Wasm services to stop and awaits their clean teardown.
    pub fn shutdown(self: *Kernel) void {
        if (self.shutting_down.swap(true, .acq_rel)) return;
        self.mutex.lockUncancelable(self.io);
        for (self.services.items) |rec| {
            if (rec.kind != .kernel) rec.stop_requested.store(true, .release);
        }
        self.mutex.unlock(self.io);
        self.service_group.await(self.io) catch {};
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
            .io = self.io,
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
        @memset(ops, .{});
        s.* = .{
            .kernel = self,
            .gpa = self.gpa,
            .principal = principal,
            .ops = ops,
        };
        return s;
    }

    /// Spawns a new managed Wasm service (`.oneshot` or `.daemon`) asynchronously.
    pub fn spawnService(self: *Kernel, req: upi.SpawnRequest) !upi.ServiceId {
        if (req.kind == .kernel or !auth.validSubject(req.name) or !ufsi.validPath(req.module_path)) {
            return error.InvalidArgument;
        }

        self.mutex.lockUncancelable(self.io);
        if (self.services.items.len >= self.options.max_services) {
            self.mutex.unlock(self.io);
            return error.ResourceExhausted;
        }

        const rec = self.gpa.create(ServiceRecord) catch {
            self.mutex.unlock(self.io);
            return error.OutOfMemory;
        };
        errdefer self.gpa.destroy(rec);

        const name_copy = self.gpa.dupe(u8, req.name) catch {
            self.mutex.unlock(self.io);
            return error.OutOfMemory;
        };
        errdefer self.gpa.free(name_copy);

        const mod_copy = self.gpa.dupe(u8, req.module_path) catch {
            self.mutex.unlock(self.io);
            return error.OutOfMemory;
        };
        errdefer self.gpa.free(mod_copy);

        const grants = self.gpa.alloc(OwnedGrant, req.grants.len) catch {
            self.mutex.unlock(self.io);
            return error.OutOfMemory;
        };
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
                .scope = self.gpa.dupe(u8, g.scope) catch {
                    self.mutex.unlock(self.io);
                    return error.OutOfMemory;
                },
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
            .io = self.io,
            .gpa = self.gpa,
            .max_log_bytes = self.options.max_log_bytes,
        };

        self.services.append(self.gpa, rec) catch {
            self.mutex.unlock(self.io);
            return error.OutOfMemory;
        };
        self.mutex.unlock(self.io);

        self.service_group.concurrent(self.io, serviceSupervisorTask, .{ self, rec }) catch {
            self.mutex.lockUncancelable(self.io);
            rec.state = .failed;
            rec.exit_code = -1;
            self.cond.broadcast(self.io);
            self.mutex.unlock(self.io);
            return error.ResourceExhausted;
        };

        return sid;
    }

    pub fn stopService(self: *Kernel, id: upi.ServiceId) error{ NotFound, PermissionDenied }!void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const rec = self.findServiceLocked(id) orelse return error.NotFound;
        if (rec.kind == .kernel) return error.PermissionDenied;
        rec.stop_requested.store(true, .release);
    }

    /// Blocks until service `id` reaches a terminal state (`.exited`, `.failed`, `.killed`).
    pub fn waitService(self: *Kernel, id: upi.ServiceId) error{NotFound}!upi.WaitResult {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        while (true) {
            const rec = self.findServiceLocked(id) orelse return error.NotFound;
            if (rec.state.isTerminal()) {
                return .{
                    .state = rec.state,
                    .exit_code = rec.exit_code,
                    .instructions = rec.instructions,
                    .goroutines = rec.goroutines,
                };
            }
            self.cond.waitUncancelable(self.io, &self.mutex);
        }
    }

    pub fn getBoundPort(self: *Kernel, id: upi.ServiceId) u16 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const rec = self.findServiceLocked(id) orelse return 0;
        return rec.bound_port.load(.acquire);
    }

    pub fn copyLogs(self: *Kernel, gpa: std.mem.Allocator, id: upi.ServiceId) ![]u8 {
        self.mutex.lockUncancelable(self.io);
        const rec = self.findServiceLocked(id) orelse {
            self.mutex.unlock(self.io);
            return error.NotFound;
        };
        self.mutex.unlock(self.io);

        rec.log_mutex.lockUncancelable(self.io);
        defer rec.log_mutex.unlock(self.io);
        return gpa.dupe(u8, rec.log_buf.items);
    }

    fn serviceExists(self: *Kernel, id: upi.ServiceId) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.findServiceLocked(id) != null;
    }

    fn pollWaitResult(self: *Kernel, id: upi.ServiceId) ?upi.WaitResult {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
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
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var e: wire.Encoder = .{ .buf = out };
        try e.int(u16, @intCast(self.services.items.len));
        for (self.services.items) |rec| {
            try upi.encodeServiceInfo(&e, .{
                .id = rec.id,
                .kind = rec.kind,
                .state = rec.state,
                .exit_code = rec.exit_code,
                .goroutines = rec.goroutines,
                .instructions = rec.instructions,
                .name = rec.name,
                .module_path = rec.module_path,
            });
        }
        return e.written();
    }

    fn encodeServiceInfo(self: *Kernel, id: upi.ServiceId, out: []u8) ![]u8 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const rec = self.findServiceLocked(id) orelse return error.NotFound;
        var e: wire.Encoder = .{ .buf = out };
        try upi.encodeServiceInfo(&e, .{
            .id = rec.id,
            .kind = rec.kind,
            .state = rec.state,
            .exit_code = rec.exit_code,
            .goroutines = rec.goroutines,
            .instructions = rec.instructions,
            .name = rec.name,
            .module_path = rec.module_path,
        });
        return e.written();
    }

    fn encodeServiceLogs(self: *Kernel, id: upi.ServiceId, offset: u32, max_len: u32, out: []u8) ![]u8 {
        self.mutex.lockUncancelable(self.io);
        const rec = self.findServiceLocked(id) orelse {
            self.mutex.unlock(self.io);
            return error.NotFound;
        };
        self.mutex.unlock(self.io);

        rec.log_mutex.lockUncancelable(self.io);
        defer rec.log_mutex.unlock(self.io);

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

        var out: std.ArrayListUnmanaged(u8) = .empty;
        errdefer out.deinit(self.gpa);
        var chunk: [ufsi.max_io_len]u8 = undefined;
        var off: u64 = 0;
        while (true) {
            const r = try self.fs.read(&sess, h, off, &chunk);
            if (r.len == 0) break;
            try out.appendSlice(self.gpa, chunk[0..r.len]);
            off += r.len;
            if (r.eof) break;
        }
        return out.toOwnedSlice(self.gpa);
    }

    // -------------------------------------------------------------------------
    // Kernel Service Supervisor Task (one per managed Wasm service)
    // -------------------------------------------------------------------------

    fn serviceSupervisorTask(self: *Kernel, rec: *ServiceRecord) void {
        const wasm_bytes = self.readModuleFromFs(rec.module_path) catch {
            rec.logLine("[kernel] failed to read module from UFSI");
            self.finishService(rec, .failed, -1, 0, 0);
            return;
        };
        defer self.gpa.free(wasm_bytes);

        // Strict load-time verification (rejects WASI / env / malformed modules).
        var mod = wasm_mod.parseAndVerify(self.gpa, wasm_bytes, .{}) catch |err| {
            var buf: [128]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "[kernel] rejected module: {s}", .{@errorName(err)}) catch "[kernel] rejected module";
            rec.logLine(msg);
            self.finishService(rec, .failed, -2, 0, 0);
            return;
        };
        defer mod.deinit();

        while (true) {
            self.mutex.lockUncancelable(self.io);
            rec.state = .running;
            self.mutex.unlock(self.io);

            const run_outcome = self.runOneServiceAttempt(rec, &mod);

            if (rec.stop_requested.load(.acquire)) {
                self.finishService(rec, .killed, -15, run_outcome.instructions, run_outcome.goroutines);
                return;
            }

            const failed = run_outcome.trapped or run_outcome.exit_code != 0;
            const should_restart = rec.kind == .daemon and
                rec.restarts < self.options.max_restarts and
                (rec.restart_policy == .always or (rec.restart_policy == .on_failure and failed));

            if (should_restart) {
                rec.restarts += 1;
                rec.logLine("[kernel] restarting supervised daemon service...");
                continue;
            }

            const final_state: upi.ServiceState = if (failed) .failed else .exited;
            self.finishService(rec, final_state, run_outcome.exit_code, run_outcome.instructions, run_outcome.goroutines);
            return;
        }
    }

    const AttemptOutcome = struct {
        trapped: bool = false,
        exit_code: i32 = 0,
        instructions: u64 = 0,
        goroutines: u32 = 0,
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

    fn runOneServiceAttempt(self: *Kernel, rec: *ServiceRecord, mod: *const wasm_mod.Module) AttemptOutcome {
        var host_env = exec_host.Host.init(self.gpa, .{
            .log_enabled = true,
            .log_max_bytes = 0, // Kernel stores logs in `rec.log_buf` via `log_sink`
            .log_sink = .{ .ctx = rec, .writeFn = ServiceRecord.appendLog },
        });
        defer host_env.deinit();

        // Optional per-service capability endpoints wired from `rec.grants`
        var fs_ctx: ?LocalFsCtx = null;
        var fs_ep: ?exec_host.LocalEndpoint = null;
        defer {
            if (fs_ep) |*ep| ep.deinit();
            if (fs_ctx) |*c| self.fs.deinitSession(&c.session);
        }

        var kv_ctx: ?LocalKvCtx = null;
        var kv_ep: ?exec_host.LocalEndpoint = null;
        defer {
            if (kv_ep) |*ep| ep.deinit();
            if (kv_ctx) |*c| self.kv.deinitSession(&c.session);
        }

        var net_srv: ?*netd.NetService = null;
        defer if (net_srv) |ns| ns.deinit();

        var upi_sess: ?*UpiSession = null;
        defer if (upi_sess) |us| us.deinit();

        var con_sess: ?*uconi_srv.ConsoleSession = null;
        defer if (con_sess) |cs| cs.deinit();

        for (rec.grants) |g| {
            const tok_id = self.next_token_id.fetchAdd(1, .monotonic);
            switch (g.interface) {
                .ufsi => {
                    if (fs_ctx != null) continue;
                    fs_ctx = .{ .fs = &self.fs };
                    self.fs.initSession(&fs_ctx.?.session);
                    fs_ep = exec_host.LocalEndpoint.init(self.gpa, &fs_ctx.?, LocalFsCtx.dispatch, 32) catch return .{ .trapped = true, .exit_code = -3 };
                    _ = host_env.grantCapability(.{
                        .interface = ufsi.interface_id,
                        .interface_version = ufsi.version,
                        .target = .{ .local = &fs_ep.? },
                    }) catch return .{ .trapped = true, .exit_code = -3 };
                },
                .uci => {
                    if (kv_ctx != null) continue;
                    const tok = auth.mintToken(&self.cluster_key, .{
                        .token_id = tok_id,
                        .interface = uci.interface_id,
                        .interface_version = uci.version,
                        .subject = rec.name,
                        .scope = g.scope,
                        .rights = g.rights,
                    }) catch return .{ .trapped = true, .exit_code = -3 };
                    const p = auth.verifyToken(&self.cluster_key, &tok, uci.interface_id, uci.version, 0) catch return .{ .trapped = true, .exit_code = -3 };
                    kv_ctx = .{ .store = &self.kv };
                    self.kv.initSession(&kv_ctx.?.session);
                    self.kv.onAuthenticated(&kv_ctx.?.session, p);
                    kv_ep = exec_host.LocalEndpoint.init(self.gpa, &kv_ctx.?, LocalKvCtx.dispatch, 32) catch return .{ .trapped = true, .exit_code = -3 };
                    _ = host_env.grantCapability(.{
                        .interface = uci.interface_id,
                        .interface_version = uci.version,
                        .target = .{ .local = &kv_ep.? },
                    }) catch return .{ .trapped = true, .exit_code = -3 };
                },
                .uni => {
                    if (net_srv != null) continue;
                    const tok = auth.mintToken(&self.cluster_key, .{
                        .token_id = tok_id,
                        .interface = uni.interface_id,
                        .interface_version = uni.version,
                        .subject = rec.name,
                        .scope = g.scope,
                        .rights = g.rights,
                    }) catch return .{ .trapped = true, .exit_code = -3 };
                    const p = auth.verifyToken(&self.cluster_key, &tok, uni.interface_id, uni.version, 0) catch return .{ .trapped = true, .exit_code = -3 };
                    net_srv = netd.NetService.init(self.gpa, self.io, .{
                        .principal = p,
                        .require_auth = true,
                        .bound_port_sink = &rec.bound_port,
                    }) catch return .{ .trapped = true, .exit_code = -3 };
                    _ = host_env.grantCapability(.{
                        .interface = uni.interface_id,
                        .interface_version = uni.version,
                        .target = .{ .async_local = net_srv.?.asyncEndpoint() },
                    }) catch return .{ .trapped = true, .exit_code = -3 };
                },
                .upi => {
                    if (upi_sess != null) continue;
                    const tok = auth.mintToken(&self.cluster_key, .{
                        .token_id = tok_id,
                        .interface = upi.interface_id,
                        .interface_version = upi.version,
                        .subject = rec.name,
                        .scope = g.scope,
                        .rights = g.rights,
                    }) catch return .{ .trapped = true, .exit_code = -3 };
                    const p = auth.verifyToken(&self.cluster_key, &tok, upi.interface_id, upi.version, 0) catch return .{ .trapped = true, .exit_code = -3 };
                    upi_sess = self.openUpiSession(p) catch return .{ .trapped = true, .exit_code = -3 };
                    _ = host_env.grantCapability(.{
                        .interface = upi.interface_id,
                        .interface_version = upi.version,
                        .target = .{ .async_local = upi_sess.?.asyncEndpoint() },
                    }) catch return .{ .trapped = true, .exit_code = -3 };
                },
                .uconi => {
                    if (con_sess != null) continue;
                    const con = self.options.console orelse continue;
                    const tok = auth.mintToken(&self.cluster_key, .{
                        .token_id = tok_id,
                        .interface = uconi.interface_id,
                        .interface_version = uconi.version,
                        .subject = rec.name,
                        .scope = g.scope,
                        .rights = g.rights,
                    }) catch return .{ .trapped = true, .exit_code = -3 };
                    const p = auth.verifyToken(&self.cluster_key, &tok, uconi.interface_id, uconi.version, 0) catch return .{ .trapped = true, .exit_code = -3 };
                    con_sess = con.openSession(p) catch return .{ .trapped = true, .exit_code = -3 };
                    _ = host_env.grantCapability(.{
                        .interface = uconi.interface_id,
                        .interface_version = uconi.version,
                        .target = .{ .async_local = con_sess.?.asyncEndpoint() },
                    }) catch return .{ .trapped = true, .exit_code = -3 };
                },
                else => {},
            }
        }

        var inst = wasm_vm.Instance.init(self.gpa, mod, &host_env, .{ .fuel = rec.fuel }) catch |err| {
            var buf: [96]u8 = undefined;
            const msg = std.fmt.bufPrint(&buf, "[kernel] instance init failed: {s}", .{@errorName(err)}) catch "[kernel] init failed";
            rec.logLine(msg);
            return .{ .trapped = true, .exit_code = -4 };
        };
        defer inst.deinit();

        var sched = scheduler.Scheduler.init(self.gpa, &inst, &host_env, .{
            .quantum = self.options.default_quantum,
            .virtual_clock = self.options.virtual_clock,
            .io = self.io,
            .stop_flag = &rec.stop_requested,
        }) catch return .{ .trapped = true, .exit_code = -5 };
        defer sched.deinit();

        const stats = sched.runStart() catch |err| {
            if (err != error.Stopped) {
                var buf: [96]u8 = undefined;
                const msg = std.fmt.bufPrint(&buf, "[kernel] service trapped: {s}", .{@errorName(err)}) catch "[kernel] trapped";
                rec.logLine(msg);
            }
            return .{
                .trapped = true,
                .exit_code = -6,
                .instructions = inst.instructions_executed,
                .goroutines = sched.goroutines_spawned,
            };
        };

        return .{
            .trapped = false,
            .exit_code = stats.exit_code,
            .instructions = stats.instructions_executed,
            .goroutines = stats.goroutines_spawned,
        };
    }

    fn finishService(
        self: *Kernel,
        rec: *ServiceRecord,
        state: upi.ServiceState,
        exit_code: i32,
        instructions: u64,
        goroutines: u32,
    ) void {
        self.mutex.lockUncancelable(self.io);
        rec.state = state;
        rec.exit_code = exit_code;
        rec.instructions = instructions;
        rec.goroutines = goroutines;
        self.cond.broadcast(self.io);
        self.mutex.unlock(self.io);
    }
};
