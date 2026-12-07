//! Cellaris Kernel In-Memory Service Provider Channel (Wasm-to-Wasm IPC).
//!
//! Bridges a user-space WebAssembly provider service's `[[provides]]` port
//! (exposed to the provider via `USVC v1`) with any number of consumer services
//! bound to that port (exposed to consumers via the target protocol, e.g. `UFSI v1`).
//!
//! Runs completely non-blocking inside `Kernel.step()` with ZERO OS threads:
//!   1. Consumer submits a protocol request -> parks on `cellaris.wait`.
//!   2. Kernel delivers `(req_id, opcode, rights, scope, payload)` to provider's `USVC.RECV`.
//!   3. Provider handles the request and calls `USVC.REPLY_OK` / `USVC.REPLY_ERR`.
//!   4. Consumer wakes up with the reply payload or wire `ErrorCode`.
//!   5. If the provider stops or crashes, `deactivate()` immediately fails all
//!      in-flight requests with `ErrorCode.unavailable` so consumers never hang.
const std = @import("std");
const pal = @import("../pal/pal.zig");
const wire = @import("../protocols/core/wire.zig");
const outcome_mod = @import("../protocols/core/outcome.zig");
const auth = @import("../protocols/core/auth.zig");
const usvc = @import("../protocols/usvc/v1.zig");
const exec_host = @import("../exec/host.zig");

pub const max_inflight_reqs = 32;
pub const max_server_ops = 16;

const ReqState = enum {
    free,
    queued,
    in_flight,
    completed,
    failed,
    abandoned,
};

const ReqSlot = struct {
    state: ReqState = .free,
    session_id: u64 = 0,
    op_id: wire.OperationId = 0,
    req_id: u64 = 0,
    opcode: u16 = 0,
    rights: auth.Rights = .{},
    scope_buf: [auth.max_scope_len]u8 = undefined,
    scope_len: u8 = 0,
    req_payload: []u8 = &.{},
    resp_payload: []u8 = &.{},
    error_code: wire.ErrorCode = .internal_error,
    reported: bool = false,
    done_seq: u64 = 0,
    enqueue_seq: u64 = 0,

    fn scope(self: *const ReqSlot) []const u8 {
        return self.scope_buf[0..self.scope_len];
    }
};

const ServerOpState = enum {
    free,
    pending_recv,
    completed,
    failed,
    abandoned,
};

const ServerOpSlot = struct {
    state: ServerOpState = .free,
    op_id: wire.OperationId = 0,
    payload: []u8 = &.{},
    code: wire.ErrorCode = .internal_error,
    reported: bool = false,
    done_seq: u64 = 0,
};

pub const ProviderChannel = struct {
    gpa: std.mem.Allocator,
    mutex: pal.Mutex = .init,
    active: bool = false,
    interface: wire.InterfaceId,
    interface_version: u16,
    provided_rights: auth.Rights,

    reqs: []ReqSlot,
    server_ops: []ServerOpSlot,
    scratch: []u8,

    next_req_seq: u64 = 1,
    next_srv_seq: u64 = 1,
    next_session_id: u64 = 1,
    enqueue_counter: u64 = 0,
    done_counter: u64 = 0,
    srv_done_counter: u64 = 0,

    pub fn init(
        gpa: std.mem.Allocator,
        interface: wire.InterfaceId,
        interface_version: u16,
        provided_rights: auth.Rights,
    ) !*ProviderChannel {
        const ch = try gpa.create(ProviderChannel);
        errdefer gpa.destroy(ch);

        const reqs = try gpa.alloc(ReqSlot, max_inflight_reqs);
        errdefer gpa.free(reqs);
        @memset(reqs, .{});

        const server_ops = try gpa.alloc(ServerOpSlot, max_server_ops);
        errdefer gpa.free(server_ops);
        @memset(server_ops, .{});

        const scratch = try gpa.alloc(u8, wire.max_payload_len);
        errdefer gpa.free(scratch);

        ch.* = .{
            .gpa = gpa,
            .interface = interface,
            .interface_version = interface_version,
            .provided_rights = provided_rights,
            .reqs = reqs,
            .server_ops = server_ops,
            .scratch = scratch,
        };
        return ch;
    }

    pub fn deinit(self: *ProviderChannel) void {
        self.deactivate();
        self.mutex.lock();
        for (self.reqs) |*r| {
            if (r.req_payload.len > 0) self.gpa.free(r.req_payload);
            if (r.resp_payload.len > 0) self.gpa.free(r.resp_payload);
        }
        for (self.server_ops) |*s| {
            if (s.payload.len > 0) self.gpa.free(s.payload);
        }
        self.mutex.unlock();

        self.gpa.free(self.reqs);
        self.gpa.free(self.server_ops);
        self.gpa.free(self.scratch);
        self.gpa.destroy(self);
    }

    pub fn activate(self: *ProviderChannel) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.active = true;
    }

    /// Marks the provider inactive, fails all queued/in-flight consumer requests
    /// with `.unavailable`, and clears parked server ops so neither side deadlocks.
    pub fn deactivate(self: *ProviderChannel) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.active = false;
        for (self.reqs) |*r| {
            if (r.state == .queued or r.state == .in_flight) {
                if (r.req_payload.len > 0) {
                    self.gpa.free(r.req_payload);
                    r.req_payload = &.{};
                }
                self.done_counter += 1;
                r.state = .failed;
                r.error_code = .unavailable;
                r.done_seq = self.done_counter;
            }
        }
        for (self.server_ops) |*s| {
            if (s.payload.len > 0) self.gpa.free(s.payload);
            s.* = .{};
        }
    }

    pub fn isActive(self: *ProviderChannel) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.active;
    }

    pub fn openConsumerSession(self: *ProviderChannel, gpa: std.mem.Allocator, principal: auth.Principal) !*ConsumerSession {
        self.mutex.lock();
        const sid = self.next_session_id;
        self.next_session_id += 1;
        self.mutex.unlock();

        const cs = try gpa.create(ConsumerSession);
        cs.* = .{
            .gpa = gpa,
            .channel = self,
            .principal = principal,
            .session_id = sid,
        };
        return cs;
    }

    /// Returns the server-side `USVC v1` `AsyncEndpoint` granted to the provider Wasm service.
    pub fn serverEndpoint(self: *ProviderChannel) exec_host.AsyncEndpoint {
        return .{
            .ctx = self,
            .gpa = self.gpa,
            .submitFn = srvSubmitCb,
            .pollFn = srvPollCb,
            .tryWaitFn = srvTryWaitCb,
            .tryWaitAnyFn = srvTryWaitAnyCb,
            .abandonFn = srvAbandonCb,
        };
    }

    // -------------------------------------------------------------------------
    // Internal delivery engine (caller holds `self.mutex`)
    // -------------------------------------------------------------------------

    fn tryDeliverLocked(self: *ProviderChannel) void {
        while (true) {
            // Find oldest pending server RECV
            const srv_slot: *ServerOpSlot = for (self.server_ops) |*s| {
                if (s.state == .pending_recv) break s;
            } else return;

            // Find oldest queued consumer request
            var best_req: ?*ReqSlot = null;
            for (self.reqs) |*r| {
                if (r.state != .queued) continue;
                if (best_req == null or r.enqueue_seq < best_req.?.enqueue_seq) {
                    best_req = r;
                }
            }
            const req = best_req orelse return;

            const enc = usvc.encodeResult(.{ .recv = .{
                .req_id = req.req_id,
                .opcode = req.opcode,
                .rights = req.rights,
                .scope = req.scope(),
                .payload = req.req_payload,
            } }, self.scratch) catch {
                // Fail oversized request cleanly
                if (req.req_payload.len > 0) {
                    self.gpa.free(req.req_payload);
                    req.req_payload = &.{};
                }
                self.done_counter += 1;
                req.state = .failed;
                req.error_code = .resource_exhausted;
                req.done_seq = self.done_counter;
                continue;
            };

            const owned = self.gpa.dupe(u8, enc) catch {
                self.srv_done_counter += 1;
                srv_slot.state = .failed;
                srv_slot.code = .resource_exhausted;
                srv_slot.done_seq = self.srv_done_counter;
                return;
            };

            // Request payload is now copied into server's RECV result; free request buffer.
            if (req.req_payload.len > 0) {
                self.gpa.free(req.req_payload);
                req.req_payload = &.{};
            }
            req.state = .in_flight;

            self.srv_done_counter += 1;
            srv_slot.payload = owned;
            srv_slot.state = .completed;
            srv_slot.done_seq = self.srv_done_counter;
        }
    }

    // -------------------------------------------------------------------------
    // Server-side USVC v1 AsyncEndpoint callbacks
    // -------------------------------------------------------------------------

    fn lookupSrvOpLocked(self: *ProviderChannel, id: wire.OperationId) ?*ServerOpSlot {
        const idx: usize = @intCast(id & 0xffff);
        if (idx >= self.server_ops.len) return null;
        const s = &self.server_ops[idx];
        if (s.state == .free or s.op_id != id) return null;
        return s;
    }

    fn allocSrvOpLocked(self: *ProviderChannel) outcome_mod.SubmitError!*ServerOpSlot {
        const idx = for (self.server_ops, 0..) |s, i| {
            if (s.state == .free) break i;
        } else return error.TooManyOutstanding;
        const id: wire.OperationId = (self.next_srv_seq << 16) | idx;
        self.next_srv_seq += 1;
        self.server_ops[idx] = .{ .state = .pending_recv, .op_id = id };
        return &self.server_ops[idx];
    }

    fn srvCompleteLocked(self: *ProviderChannel, s: *ServerOpSlot) void {
        self.srv_done_counter += 1;
        s.state = .completed;
        s.payload = &.{};
        s.done_seq = self.srv_done_counter;
    }

    fn srvFailLocked(self: *ProviderChannel, s: *ServerOpSlot, code: wire.ErrorCode) void {
        self.srv_done_counter += 1;
        s.state = .failed;
        s.code = code;
        s.done_seq = self.srv_done_counter;
    }

    fn findInFlightReqLocked(self: *ProviderChannel, req_id: u64) ?*ReqSlot {
        for (self.reqs) |*r| {
            if (r.state == .in_flight and r.req_id == req_id) return r;
        }
        return null;
    }

    fn srvSubmitCb(ctx: *anyopaque, opcode: u16, payload: []const u8) outcome_mod.SubmitError!wire.OperationId {
        const self: *ProviderChannel = @ptrCast(@alignCast(ctx));
        if (payload.len > wire.max_payload_len) return error.PayloadTooLarge;
        self.mutex.lock();
        defer self.mutex.unlock();

        const s = try self.allocSrvOpLocked();
        const op_id = s.op_id;

        const req = usvc.decodeRequest(opcode, payload) catch |err| {
            self.srvFailLocked(s, usvc.errorCode(err));
            return op_id;
        };

        switch (req) {
            .recv => {
                s.state = .pending_recv;
                self.tryDeliverLocked();
            },
            .reply_ok => |r| {
                const slot = self.findInFlightReqLocked(r.req_id) orelse {
                    self.srvFailLocked(s, .not_found);
                    return op_id;
                };
                const owned: []u8 = if (r.payload.len > 0)
                    self.gpa.dupe(u8, r.payload) catch {
                        self.srvFailLocked(s, .resource_exhausted);
                        return op_id;
                    }
                else
                    &.{};
                self.done_counter += 1;
                slot.resp_payload = owned;
                slot.state = .completed;
                slot.done_seq = self.done_counter;
                self.srvCompleteLocked(s);
            },
            .reply_err => |r| {
                const slot = self.findInFlightReqLocked(r.req_id) orelse {
                    self.srvFailLocked(s, .not_found);
                    return op_id;
                };
                self.done_counter += 1;
                slot.error_code = r.code;
                slot.state = .failed;
                slot.done_seq = self.done_counter;
                self.srvCompleteLocked(s);
            },
        }
        return op_id;
    }

    fn srvPollCb(ctx: *anyopaque, id: wire.OperationId) ?exec_host.PollState {
        const self: *ProviderChannel = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        const s = self.lookupSrvOpLocked(id) orelse return null;
        return switch (s.state) {
            .free => null,
            .pending_recv => .accepted,
            .completed => .completed,
            .failed => .failed,
            .abandoned => .cancelled,
        };
    }

    fn srvTryWaitCb(ctx: *anyopaque, id: wire.OperationId) exec_host.TryWaitResult {
        const self: *ProviderChannel = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        const s = self.lookupSrvOpLocked(id) orelse return .{ .err = .unknown_operation };
        switch (s.state) {
            .pending_recv => return .pending,
            .completed => {
                const out: outcome_mod.Outcome = .{ .completed = .{ .payload = s.payload } };
                s.payload = &.{};
                s.* = .{};
                return .{ .ready = out };
            },
            .failed => {
                const out: outcome_mod.Outcome = .{ .failed = .{ .code = s.code, .accepted = true } };
                s.* = .{};
                return .{ .ready = out };
            },
            else => return .{ .err = .unknown_operation },
        }
    }

    fn srvTryWaitAnyCb(ctx: *anyopaque) exec_host.TryWaitAnyResult {
        const self: *ProviderChannel = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        var best: ?*ServerOpSlot = null;
        var any_live = false;
        for (self.server_ops) |*s| {
            if (s.state == .free or s.state == .abandoned or s.reported) continue;
            any_live = true;
            if ((s.state == .completed or s.state == .failed) and (best == null or s.done_seq < best.?.done_seq)) {
                best = s;
            }
        }
        if (best) |s| {
            s.reported = true;
            return .{ .ready = s.op_id };
        }
        return if (any_live) .pending else .{ .err = .no_operations };
    }

    fn srvAbandonCb(ctx: *anyopaque, id: wire.OperationId) void {
        const self: *ProviderChannel = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        const s = self.lookupSrvOpLocked(id) orelse return;
        if (s.payload.len > 0) self.gpa.free(s.payload);
        s.* = .{};
    }
};

/// Consumer-side capability session bound to a `ProviderChannel`.
pub const ConsumerSession = struct {
    gpa: std.mem.Allocator,
    channel: *ProviderChannel,
    principal: auth.Principal,
    session_id: u64,

    pub fn deinit(self: *ConsumerSession) void {
        const ch = self.channel;
        ch.mutex.lock();
        for (ch.reqs) |*r| {
            if (r.state != .free and r.session_id == self.session_id) {
                if (r.req_payload.len > 0) ch.gpa.free(r.req_payload);
                if (r.resp_payload.len > 0) ch.gpa.free(r.resp_payload);
                r.* = .{};
            }
        }
        ch.mutex.unlock();
        self.gpa.destroy(self);
    }

    pub fn asyncEndpoint(self: *ConsumerSession) exec_host.AsyncEndpoint {
        return .{
            .ctx = self,
            .gpa = self.channel.gpa,
            .submitFn = submitCb,
            .pollFn = pollCb,
            .tryWaitFn = tryWaitCb,
            .tryWaitAnyFn = tryWaitAnyCb,
            .abandonFn = abandonCb,
        };
    }

    fn lookupLocked(self: *ConsumerSession, id: wire.OperationId) ?*ReqSlot {
        const ch = self.channel;
        const idx: usize = @intCast(id & 0xffff);
        if (idx >= ch.reqs.len) return null;
        const r = &ch.reqs[idx];
        if (r.state == .free or r.session_id != self.session_id or r.op_id != id) return null;
        return r;
    }

    fn submitCb(ctx: *anyopaque, opcode: u16, payload: []const u8) outcome_mod.SubmitError!wire.OperationId {
        const self: *ConsumerSession = @ptrCast(@alignCast(ctx));
        if (payload.len > wire.max_payload_len) return error.PayloadTooLarge;
        const ch = self.channel;

        ch.mutex.lock();
        defer ch.mutex.unlock();

        const idx = for (ch.reqs, 0..) |r, i| {
            if (r.state == .free) break i;
        } else return error.TooManyOutstanding;

        const seq = ch.next_req_seq;
        ch.next_req_seq += 1;
        const op_id: wire.OperationId = (seq << 16) | idx;

        if (!ch.active) {
            ch.done_counter += 1;
            ch.reqs[idx] = .{
                .state = .failed,
                .session_id = self.session_id,
                .op_id = op_id,
                .req_id = seq,
                .error_code = .unavailable,
                .done_seq = ch.done_counter,
            };
            return op_id;
        }

        const owned: []u8 = if (payload.len > 0)
            ch.gpa.dupe(u8, payload) catch return error.TooManyOutstanding
        else
            &.{};

        ch.enqueue_counter += 1;
        const sc = self.principal.scope();
        var slot: ReqSlot = .{
            .state = .queued,
            .session_id = self.session_id,
            .op_id = op_id,
            .req_id = seq,
            .opcode = opcode,
            .rights = auth.Rights.intersect(self.principal.rights, ch.provided_rights),
            .scope_len = @intCast(sc.len),
            .req_payload = owned,
            .enqueue_seq = ch.enqueue_counter,
        };
        @memcpy(slot.scope_buf[0..sc.len], sc);
        ch.reqs[idx] = slot;

        ch.tryDeliverLocked();
        return op_id;
    }

    fn pollCb(ctx: *anyopaque, id: wire.OperationId) ?exec_host.PollState {
        const self: *ConsumerSession = @ptrCast(@alignCast(ctx));
        const ch = self.channel;
        ch.mutex.lock();
        defer ch.mutex.unlock();
        const r = self.lookupLocked(id) orelse return null;
        return switch (r.state) {
            .free => null,
            .queued, .in_flight => .accepted,
            .completed => .completed,
            .failed => .failed,
            .abandoned => .cancelled,
        };
    }

    fn tryWaitCb(ctx: *anyopaque, id: wire.OperationId) exec_host.TryWaitResult {
        const self: *ConsumerSession = @ptrCast(@alignCast(ctx));
        const ch = self.channel;
        ch.mutex.lock();
        defer ch.mutex.unlock();
        const r = self.lookupLocked(id) orelse return .{ .err = .unknown_operation };
        switch (r.state) {
            .queued, .in_flight => return .pending,
            .completed => {
                const out: outcome_mod.Outcome = .{ .completed = .{ .payload = r.resp_payload } };
                r.resp_payload = &.{};
                if (r.req_payload.len > 0) ch.gpa.free(r.req_payload);
                r.* = .{};
                return .{ .ready = out };
            },
            .failed => {
                const out: outcome_mod.Outcome = .{ .failed = .{ .code = r.error_code, .accepted = true } };
                if (r.req_payload.len > 0) ch.gpa.free(r.req_payload);
                if (r.resp_payload.len > 0) ch.gpa.free(r.resp_payload);
                r.* = .{};
                return .{ .ready = out };
            },
            else => return .{ .err = .unknown_operation },
        }
    }

    fn tryWaitAnyCb(ctx: *anyopaque) exec_host.TryWaitAnyResult {
        const self: *ConsumerSession = @ptrCast(@alignCast(ctx));
        const ch = self.channel;
        ch.mutex.lock();
        defer ch.mutex.unlock();
        var best: ?*ReqSlot = null;
        var any_live = false;
        for (ch.reqs) |*r| {
            if (r.state == .free or r.state == .abandoned or r.reported or r.session_id != self.session_id) continue;
            any_live = true;
            if ((r.state == .completed or r.state == .failed) and (best == null or r.done_seq < best.?.done_seq)) {
                best = r;
            }
        }
        if (best) |r| {
            r.reported = true;
            return .{ .ready = r.op_id };
        }
        return if (any_live) .pending else .{ .err = .no_operations };
    }

    fn abandonCb(ctx: *anyopaque, id: wire.OperationId) void {
        const self: *ConsumerSession = @ptrCast(@alignCast(ctx));
        const ch = self.channel;
        ch.mutex.lock();
        defer ch.mutex.unlock();
        const r = self.lookupLocked(id) orelse return;
        if (r.req_payload.len > 0) ch.gpa.free(r.req_payload);
        if (r.resp_payload.len > 0) ch.gpa.free(r.resp_payload);
        r.* = .{};
    }
};
