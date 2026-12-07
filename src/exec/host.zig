//! Layer E — Cellaris Guest Host Environment & Capability ABI (engine-agnostic).
//!
//! Defines the ONLY interface through which untrusted guest programs (Wasm
//! modules today, custom Cellaris bytecode tomorrow) can interact with the system.
//!
//! Security properties:
//! * Guests cannot open sockets, files, or issue OS syscalls.
//! * Guests cannot forge EndpointIds or InterfaceIds: every operation targets
//!   an explicit `CapId` granted by the host at launch, and the host fills in
//!   `interface` and `interface_version` from the capability itself.
//! * All guest memory accesses are strictly bounds-checked against `guest_mem`.
//! * Pending operations and log output are explicitly bounded.
const std = @import("std");
const pal = @import("../pal/pal.zig");
const wire = @import("../protocols/core/wire.zig");
const outcome_mod = @import("../protocols/core/outcome.zig");
const client_rt = if (pal.is_hosted) @import("../runtime/client.zig") else struct {};

pub const host_module_name = "cellaris";

/// Negative status codes returned by Cellaris hostcalls. `0` means success.
pub const AbiStatus = enum(i32) {
    ok = 0,
    invalid_cap = -1,
    invalid_memory = -2,
    payload_too_large = -3,
    too_many_outstanding = -4,
    disconnected = -5,
    timeout = -6,
    canceled = -7,
    unknown_operation = -8,
    buffer_too_small = -9,
    no_operations = -10,
    log_disabled = -11,
    internal_error = -12,
    pending = -13,
};

pub const OutcomeKind = enum(u32) {
    completed = 0,
    failed = 1,
    outcome_unknown = 2,
};

/// Canonical state values returned by `cellaris.poll` (non-negative).
pub const PollState = enum(i32) {
    pending_submission = 1,
    submitted = 2,
    accepted = 3,
    completed = 4,
    failed = 5,
    cancelled = 6,
    outcome_unknown = 7,

    pub fn fromClientState(s: outcome_mod.State) ?PollState {
        return switch (s) {
            .free => null,
            .pending_submission => .pending_submission,
            .submitted => .submitted,
            .accepted => .accepted,
            .completed => .completed,
            .failed => .failed,
            .cancelled => .cancelled,
            .outcome_unknown => .outcome_unknown,
        };
    }
};

/// Complete set of host functions exported under module `"cellaris"`.
/// No other host imports are permitted by the Cellaris loader.
pub const HostFn = enum(u8) {
    cap_count,
    cap_info,
    cap_port,
    submit,
    poll,
    wait,
    wait_any,
    abandon,
    log,

    pub fn name(f: HostFn) []const u8 {
        return switch (f) {
            .cap_count => "cap_count",
            .cap_info => "cap_info",
            .cap_port => "cap_port",
            .submit => "submit",
            .poll => "poll",
            .wait => "wait",
            .wait_any => "wait_any",
            .abandon => "abandon",
            .log => "log",
        };
    }

    pub fn fromName(s: []const u8) ?HostFn {
        const all = [_]HostFn{
            .cap_count,
            .cap_info,
            .cap_port,
            .submit,
            .poll,
            .wait,
            .wait_any,
            .abandon,
            .log,
        };
        for (all) |val| {
            if (std.mem.eql(u8, s, val.name())) return val;
        }
        return null;
    }
};

/// Type-erased in-process service endpoint (SIP-style local dispatch without sockets).
/// Allows guests to talk to in-process Cellaris services through the exact same
/// wire payload and capability semantics as Unix/TCP connections.
pub const LocalEndpoint = struct {
    pub const DispatchFn = *const fn (ctx: *anyopaque, opcode: u16, payload: []const u8, out: []u8) wire.DispatchResult;

    const Slot = struct {
        used: bool = false,
        id: wire.OperationId = 0,
        reported: bool = false,
        done_seq: u64 = 0,
        kind: OutcomeKind = .completed,
        error_code: wire.ErrorCode = .internal_error,
        payload: []u8 = &.{},
    };

    gpa: std.mem.Allocator,
    ctx: *anyopaque,
    dispatch_fn: DispatchFn,
    slots: []Slot,
    /// Heap-allocated response scratch buffer (avoids 64 KiB on kernel stack).
    scratch: []u8,
    next_seq: u64 = 1,
    done_counter: u64 = 0,

    pub fn init(gpa: std.mem.Allocator, ctx: *anyopaque, dispatch_fn: DispatchFn, max_outstanding: u16) !LocalEndpoint {
        std.debug.assert(max_outstanding > 0);
        const slots = try gpa.alloc(Slot, max_outstanding);
        errdefer gpa.free(slots);
        @memset(slots, .{});
        const scratch = try gpa.alloc(u8, wire.max_payload_len);
        return .{
            .gpa = gpa,
            .ctx = ctx,
            .dispatch_fn = dispatch_fn,
            .slots = slots,
            .scratch = scratch,
        };
    }

    pub fn deinit(self: *LocalEndpoint) void {
        for (self.slots) |*s| {
            if (s.payload.len > 0) self.gpa.free(s.payload);
        }
        self.gpa.free(self.slots);
        self.gpa.free(self.scratch);
        self.* = undefined;
    }

    pub fn submit(self: *LocalEndpoint, opcode: u16, payload: []const u8) outcome_mod.SubmitError!wire.OperationId {
        if (payload.len > wire.max_payload_len) return error.PayloadTooLarge;
        const idx = for (self.slots, 0..) |s, i| {
            if (!s.used) break i;
        } else return error.TooManyOutstanding;

        const id: wire.OperationId = (self.next_seq << 16) | idx;
        self.next_seq += 1;

        const res = self.dispatch_fn(self.ctx, opcode, payload, self.scratch);

        self.done_counter += 1;
        switch (res) {
            .completion => |bytes| {
                const owned = self.gpa.dupe(u8, bytes) catch return error.TooManyOutstanding;
                self.slots[idx] = .{
                    .used = true,
                    .id = id,
                    .done_seq = self.done_counter,
                    .kind = .completed,
                    .payload = owned,
                };
            },
            .failure => |code| {
                self.slots[idx] = .{
                    .used = true,
                    .id = id,
                    .done_seq = self.done_counter,
                    .kind = .failed,
                    .error_code = code,
                };
            },
        }
        return id;
    }

    pub fn poll(self: *LocalEndpoint, id: wire.OperationId) ?PollState {
        const slot = self.lookup(id) orelse return null;
        return switch (slot.kind) {
            .completed => .completed,
            .failed => .failed,
            .outcome_unknown => .outcome_unknown,
        };
    }

    pub fn wait(self: *LocalEndpoint, id: wire.OperationId) outcome_mod.WaitError!outcome_mod.Outcome {
        const slot = self.lookup(id) orelse return error.UnknownOperation;
        const outcome: outcome_mod.Outcome = switch (slot.kind) {
            .completed => .{ .completed = .{ .payload = slot.payload } },
            .failed => .{ .failed = .{ .code = slot.error_code, .accepted = true } },
            .outcome_unknown => .outcome_unknown,
        };
        slot.payload = &.{};
        slot.* = .{};
        return outcome;
    }

    pub fn waitAny(self: *LocalEndpoint) error{NoOperations}!wire.OperationId {
        var best: ?*Slot = null;
        for (self.slots) |*s| {
            if (!s.used or s.reported) continue;
            if (best == null or s.done_seq < best.?.done_seq) best = s;
        }
        if (best) |s| {
            s.reported = true;
            return s.id;
        }
        return error.NoOperations;
    }

    pub fn abandon(self: *LocalEndpoint, id: wire.OperationId) void {
        const slot = self.lookup(id) orelse return;
        if (slot.payload.len > 0) self.gpa.free(slot.payload);
        slot.* = .{};
    }

    fn lookup(self: *LocalEndpoint, id: wire.OperationId) ?*Slot {
        const idx: usize = @intCast(id & 0xffff);
        if (idx >= self.slots.len) return null;
        const slot = &self.slots[idx];
        if (!slot.used or slot.id != id) return null;
        return slot;
    }
};

pub const TryWaitResult = union(enum) {
    pending,
    ready: outcome_mod.Outcome,
    err: AbiStatus,
};

pub const TryWaitAnyResult = union(enum) {
    pending,
    ready: wire.OperationId,
    err: AbiStatus,
};

/// Asynchronous in-kernel endpoint (used by UTI goroutines/channels/timers,
/// UPI, UConI, and UNI). Allows non-blocking `tryWait` / `tryWaitAny` so the
/// scheduler can park a fiber without blocking an OS thread.
pub const AsyncEndpoint = struct {
    ctx: *anyopaque,
    gpa: std.mem.Allocator,
    submitFn: *const fn (ctx: *anyopaque, opcode: u16, payload: []const u8) outcome_mod.SubmitError!wire.OperationId,
    pollFn: *const fn (ctx: *anyopaque, id: wire.OperationId) ?PollState,
    tryWaitFn: *const fn (ctx: *anyopaque, id: wire.OperationId) TryWaitResult,
    tryWaitAnyFn: *const fn (ctx: *anyopaque) TryWaitAnyResult,
    abandonFn: *const fn (ctx: *anyopaque, id: wire.OperationId) void,
};

pub const CapTarget = if (pal.is_hosted) union(enum) {
    connection: *client_rt.Connection,
    local: *LocalEndpoint,
    async_local: AsyncEndpoint,
} else union(enum) {
    local: *LocalEndpoint,
    async_local: AsyncEndpoint,
};

pub const Capability = struct {
    interface: wire.InterfaceId,
    interface_version: u16,
    target: CapTarget,
    /// Guest-visible named port (e.g. `"default"`, `"logs"`, `"web-api"`, `"output"`).
    port: []const u8 = "default",
};

pub const LogSink = struct {
    ctx: *anyopaque,
    writeFn: *const fn (ctx: *anyopaque, msg: []const u8) void,
};

pub const HostOptions = struct {
    log_enabled: bool = true,
    log_max_bytes: usize = 64 * 1024,
    log_writer: if (pal.is_hosted) ?*std.Io.Writer else void = if (pal.is_hosted) null else {},
    /// Optional log sink (used by Kernel service manager for live `UPI.LOGS`).
    log_sink: ?LogSink = null,
};

pub const Host = struct {
    gpa: std.mem.Allocator,
    options: HostOptions,
    caps: std.ArrayListUnmanaged(Capability) = .empty,
    log_buf: std.ArrayListUnmanaged(u8) = .empty,

    pub fn init(gpa: std.mem.Allocator, options: HostOptions) Host {
        return .{ .gpa = gpa, .options = options };
    }

    pub fn deinit(self: *Host) void {
        self.caps.deinit(self.gpa);
        self.log_buf.deinit(self.gpa);
        self.* = undefined;
    }

    /// Grants a new capability to the guest. Returns its 1-based CapId.
    pub fn grantCapability(self: *Host, cap: Capability) !u32 {
        try self.caps.append(self.gpa, cap);
        return @intCast(self.caps.items.len);
    }

    pub fn capturedLogs(self: *const Host) []const u8 {
        return self.log_buf.items;
    }

    fn getCap(self: *Host, cap_id: i32) ?*Capability {
        if (cap_id <= 0) return null;
        const idx: usize = @intCast(cap_id - 1);
        if (idx >= self.caps.items.len) return null;
        return &self.caps.items[idx];
    }

    fn sliceGuest(guest_mem: []u8, ptr: i32, len: i32) ?[]u8 {
        if (ptr < 0 or len < 0) return null;
        const start: usize = @intCast(ptr);
        const size: usize = @intCast(len);
        if (start > guest_mem.len or size > guest_mem.len - start) return null;
        return guest_mem[start..][0..size];
    }

    /// `cellaris.cap_count() -> i32`
    pub fn capCount(self: *const Host) i32 {
        return @intCast(self.caps.items.len);
    }

    /// `cellaris.cap_info(cap_id: i32, out_ptr: i32) -> i32`
    /// Writes 8 bytes: `[interface_id: u16, interface_version: u16, reserved: u32]` (little-endian).
    pub fn capInfo(self: *Host, guest_mem: []u8, cap_id: i32, out_ptr: i32) i32 {
        const cap = self.getCap(cap_id) orelse return @intFromEnum(AbiStatus.invalid_cap);
        const out = sliceGuest(guest_mem, out_ptr, 8) orelse return @intFromEnum(AbiStatus.invalid_memory);
        std.mem.writeInt(u16, out[0..2], @intFromEnum(cap.interface), .little);
        std.mem.writeInt(u16, out[2..4], cap.interface_version, .little);
        std.mem.writeInt(u32, out[4..8], 0, .little);
        return @intFromEnum(AbiStatus.ok);
    }

    /// `cellaris.cap_port(cap_id: i32, out_ptr: i32, out_cap: i32) -> i32`
    /// Writes the capability's UTF-8 port name (e.g. `"default"`, `"logs"`, `"output"`)
    /// into guest memory and returns its byte length, or negative `AbiStatus` on error.
    pub fn capPort(self: *Host, guest_mem: []u8, cap_id: i32, out_ptr: i32, out_cap: i32) i32 {
        const cap = self.getCap(cap_id) orelse return @intFromEnum(AbiStatus.invalid_cap);
        const out = sliceGuest(guest_mem, out_ptr, out_cap) orelse return @intFromEnum(AbiStatus.invalid_memory);
        if (cap.port.len > out.len) return @intFromEnum(AbiStatus.buffer_too_small);
        @memcpy(out[0..cap.port.len], cap.port);
        return @intCast(cap.port.len);
    }

    /// `cellaris.submit(cap_id: i32, opcode: i32, req_ptr: i32, req_len: i32, out_op_id_ptr: i32) -> i32`
    pub fn submit(
        self: *Host,
        guest_mem: []u8,
        cap_id: i32,
        opcode: i32,
        req_ptr: i32,
        req_len: i32,
        out_op_id_ptr: i32,
    ) i32 {
        const cap = self.getCap(cap_id) orelse return @intFromEnum(AbiStatus.invalid_cap);
        if (opcode < 0 or opcode > std.math.maxInt(u16)) return @intFromEnum(AbiStatus.internal_error);
        const req_slice = sliceGuest(guest_mem, req_ptr, req_len) orelse return @intFromEnum(AbiStatus.invalid_memory);
        const out_id = sliceGuest(guest_mem, out_op_id_ptr, 8) orelse return @intFromEnum(AbiStatus.invalid_memory);

        const op_res = if (comptime pal.is_hosted) switch (cap.target) {
            .connection => |conn| conn.submit(cap.interface, cap.interface_version, @intCast(opcode), req_slice),
            .local => |loc| loc.submit(@intCast(opcode), req_slice),
            .async_local => |ae| ae.submitFn(ae.ctx, @intCast(opcode), req_slice),
        } else switch (cap.target) {
            .local => |loc| loc.submit(@intCast(opcode), req_slice),
            .async_local => |ae| ae.submitFn(ae.ctx, @intCast(opcode), req_slice),
        };
        const op_id = op_res catch |err| return @intFromEnum(switch (err) {
            error.Disconnected => AbiStatus.disconnected,
            error.TooManyOutstanding => AbiStatus.too_many_outstanding,
            error.PayloadTooLarge => AbiStatus.payload_too_large,
        });

        std.mem.writeInt(u64, out_id[0..8], op_id, .little);
        return @intFromEnum(AbiStatus.ok);
    }

    /// Direct host-memory submission used by native kernel modules (`cellaris_kmod_v1`).
    pub fn submitDirect(self: *Host, cap_id: i32, opcode: u16, req_slice: []const u8, out_op_id: *u64) i32 {
        const cap = self.getCap(cap_id) orelse return @intFromEnum(AbiStatus.invalid_cap);
        const op_res = if (comptime pal.is_hosted) switch (cap.target) {
            .connection => |conn| conn.submit(cap.interface, cap.interface_version, opcode, req_slice),
            .local => |loc| loc.submit(opcode, req_slice),
            .async_local => |ae| ae.submitFn(ae.ctx, opcode, req_slice),
        } else switch (cap.target) {
            .local => |loc| loc.submit(opcode, req_slice),
            .async_local => |ae| ae.submitFn(ae.ctx, opcode, req_slice),
        };
        const op_id = op_res catch |err| return @intFromEnum(switch (err) {
            error.Disconnected => AbiStatus.disconnected,
            error.TooManyOutstanding => AbiStatus.too_many_outstanding,
            error.PayloadTooLarge => AbiStatus.payload_too_large,
        });
        out_op_id.* = op_id;
        return @intFromEnum(AbiStatus.ok);
    }

    /// Direct host-memory non-blocking wait used by native kernel modules (`cellaris_kmod_v1`).
    /// Returns `0` when ready (writing `out_kind`/`out_val`), `AbiStatus.pending (-13)` if still pending,
    /// or negative `AbiStatus` on error.
    pub fn tryWaitDirect(
        self: *Host,
        cap_id: i32,
        op_id: wire.OperationId,
        out_buf: []u8,
        out_kind: *u32,
        out_val: *u32,
    ) i32 {
        const cap = self.getCap(cap_id) orelse return @intFromEnum(AbiStatus.invalid_cap);
        var meta: [12]u8 = undefined;
        const nb: NonBlockingStatus = if (comptime pal.is_hosted) switch (cap.target) {
            .connection => |conn| blk: {
                const outcome = conn.wait(op_id, .{ .duration = .{ .raw = .zero, .clock = .awake } }) catch |err| break :blk switch (err) {
                    error.Timeout => .pending,
                    error.Canceled => .{ .done = @intFromEnum(AbiStatus.canceled) },
                    error.UnknownOperation => .{ .done = @intFromEnum(AbiStatus.unknown_operation) },
                };
                break :blk .{ .done = writeOutcome(conn.gpa, outcome, out_buf, &meta) };
            },
            .async_local => |ae| tryWaitAsyncLocal(ae, op_id, out_buf, &meta),
            .local => |loc| tryWaitLocal(loc, op_id, out_buf, &meta),
        } else switch (cap.target) {
            .async_local => |ae| tryWaitAsyncLocal(ae, op_id, out_buf, &meta),
            .local => |loc| tryWaitLocal(loc, op_id, out_buf, &meta),
        };
        switch (nb) {
            .pending => return @intFromEnum(AbiStatus.pending),
            .done => |rc| {
                if (rc == 0) {
                    out_kind.* = std.mem.readInt(u32, meta[0..4], .little);
                    out_val.* = std.mem.readInt(u32, meta[4..8], .little);
                }
                return rc;
            },
        }
    }

    /// `cellaris.poll(cap_id: i32, op_id: i64) -> i32`
    pub fn poll(self: *Host, cap_id: i32, op_id_raw: i64) i32 {
        const cap = self.getCap(cap_id) orelse return @intFromEnum(AbiStatus.invalid_cap);
        const op_id: wire.OperationId = @bitCast(op_id_raw);
        const st: ?PollState = if (comptime pal.is_hosted) switch (cap.target) {
            .connection => |conn| if (conn.poll(op_id)) |s| PollState.fromClientState(s) else null,
            .local => |loc| loc.poll(op_id),
            .async_local => |ae| ae.pollFn(ae.ctx, op_id),
        } else switch (cap.target) {
            .local => |loc| loc.poll(op_id),
            .async_local => |ae| ae.pollFn(ae.ctx, op_id),
        };
        return if (st) |s| @intFromEnum(s) else @intFromEnum(AbiStatus.unknown_operation);
    }

    pub const NonBlockingStatus = union(enum) {
        pending,
        done: i32,
    };

    /// Non-blocking wait check for resumable fibers under a scheduler.
    /// Returns `.pending` if the operation has not reached a terminal state yet.
    pub fn tryWait(
        self: *Host,
        guest_mem: []u8,
        cap_id: i32,
        op_id_raw: i64,
        out_buf_ptr: i32,
        out_buf_cap: i32,
        out_meta_ptr: i32,
    ) NonBlockingStatus {
        const cap = self.getCap(cap_id) orelse return .{ .done = @intFromEnum(AbiStatus.invalid_cap) };
        const out_buf = sliceGuest(guest_mem, out_buf_ptr, out_buf_cap) orelse return .{ .done = @intFromEnum(AbiStatus.invalid_memory) };
        const out_meta = sliceGuest(guest_mem, out_meta_ptr, 12) orelse return .{ .done = @intFromEnum(AbiStatus.invalid_memory) };
        const op_id: wire.OperationId = @bitCast(op_id_raw);

        if (comptime pal.is_hosted) {
            switch (cap.target) {
                .connection => |conn| {
                    const st = conn.poll(op_id) orelse return .{ .done = @intFromEnum(AbiStatus.unknown_operation) };
                    if (!st.isTerminal()) return .pending;
                    const outcome = conn.wait(op_id, .none) catch return .{ .done = @intFromEnum(AbiStatus.unknown_operation) };
                    return .{ .done = writeOutcome(conn.gpa, outcome, out_buf, out_meta) };
                },
                .async_local => |ae| return tryWaitAsyncLocal(ae, op_id, out_buf, out_meta),
                .local => |loc| return tryWaitLocal(loc, op_id, out_buf, out_meta),
            }
        } else {
            switch (cap.target) {
                .async_local => |ae| return tryWaitAsyncLocal(ae, op_id, out_buf, out_meta),
                .local => |loc| return tryWaitLocal(loc, op_id, out_buf, out_meta),
            }
        }
    }

    fn tryWaitAsyncLocal(ae: AsyncEndpoint, op_id: wire.OperationId, out_buf: []u8, out_meta: []u8) NonBlockingStatus {
        return switch (ae.tryWaitFn(ae.ctx, op_id)) {
            .pending => .pending,
            .err => |st| .{ .done = @intFromEnum(st) },
            .ready => |outcome| .{ .done = writeOutcome(ae.gpa, outcome, out_buf, out_meta) },
        };
    }

    fn tryWaitLocal(loc: *LocalEndpoint, op_id: wire.OperationId, out_buf: []u8, out_meta: []u8) NonBlockingStatus {
        const outcome = loc.wait(op_id) catch |err| return .{ .done = @intFromEnum(switch (err) {
            error.Timeout => AbiStatus.timeout,
            error.Canceled => AbiStatus.canceled,
            error.UnknownOperation => AbiStatus.unknown_operation,
        }) };
        return .{ .done = writeOutcome(loc.gpa, outcome, out_buf, out_meta) };
    }

    /// Non-blocking waitAny check for resumable fibers under a scheduler.
    pub fn tryWaitAny(self: *Host, guest_mem: []u8, cap_id: i32, out_op_id_ptr: i32) NonBlockingStatus {
        const cap = self.getCap(cap_id) orelse return .{ .done = @intFromEnum(AbiStatus.invalid_cap) };
        const out_id = sliceGuest(guest_mem, out_op_id_ptr, 8) orelse return .{ .done = @intFromEnum(AbiStatus.invalid_memory) };

        if (comptime pal.is_hosted) {
            switch (cap.target) {
                .connection => |conn| {
                    const op_id = conn.waitAny(.{ .duration = .{ .raw = .zero, .clock = .awake } }) catch |err| return switch (err) {
                        error.Timeout => .pending,
                        error.NoOperations => .{ .done = @intFromEnum(AbiStatus.no_operations) },
                        error.Canceled => .{ .done = @intFromEnum(AbiStatus.canceled) },
                        error.UnknownOperation => .{ .done = @intFromEnum(AbiStatus.unknown_operation) },
                    };
                    std.mem.writeInt(u64, out_id[0..8], op_id, .little);
                    return .{ .done = @intFromEnum(AbiStatus.ok) };
                },
                .async_local => |ae| return tryWaitAnyAsyncLocal(ae, out_id),
                .local => |loc| return tryWaitAnyLocal(loc, out_id),
            }
        } else {
            switch (cap.target) {
                .async_local => |ae| return tryWaitAnyAsyncLocal(ae, out_id),
                .local => |loc| return tryWaitAnyLocal(loc, out_id),
            }
        }
    }

    fn tryWaitAnyAsyncLocal(ae: AsyncEndpoint, out_id: []u8) NonBlockingStatus {
        return switch (ae.tryWaitAnyFn(ae.ctx)) {
            .pending => .pending,
            .err => |st| .{ .done = @intFromEnum(st) },
            .ready => |op_id| blk: {
                std.mem.writeInt(u64, out_id[0..8], op_id, .little);
                break :blk .{ .done = @intFromEnum(AbiStatus.ok) };
            },
        };
    }

    fn tryWaitAnyLocal(loc: *LocalEndpoint, out_id: []u8) NonBlockingStatus {
        const op_id = loc.waitAny() catch return .{ .done = @intFromEnum(AbiStatus.no_operations) };
        std.mem.writeInt(u64, out_id[0..8], op_id, .little);
        return .{ .done = @intFromEnum(AbiStatus.ok) };
    }

    fn writeOutcome(payload_gpa: std.mem.Allocator, outcome: outcome_mod.Outcome, out_buf: []u8, out_meta: []u8) i32 {
        switch (outcome) {
            .completed => |c| {
                defer c.deinit(payload_gpa);
                std.mem.writeInt(u32, out_meta[0..4], @intFromEnum(OutcomeKind.completed), .little);
                std.mem.writeInt(u32, out_meta[4..8], @intCast(c.payload.len), .little);
                std.mem.writeInt(u32, out_meta[8..12], 1, .little);
                if (c.payload.len > out_buf.len) return @intFromEnum(AbiStatus.buffer_too_small);
                @memcpy(out_buf[0..c.payload.len], c.payload);
            },
            .failed => |f| {
                std.mem.writeInt(u32, out_meta[0..4], @intFromEnum(OutcomeKind.failed), .little);
                std.mem.writeInt(u32, out_meta[4..8], @intFromEnum(f.code), .little);
                std.mem.writeInt(u32, out_meta[8..12], @intFromBool(f.accepted), .little);
            },
            .outcome_unknown => {
                std.mem.writeInt(u32, out_meta[0..4], @intFromEnum(OutcomeKind.outcome_unknown), .little);
                std.mem.writeInt(u32, out_meta[4..8], 0, .little);
                std.mem.writeInt(u32, out_meta[8..12], 0, .little);
            },
        }
        return @intFromEnum(AbiStatus.ok);
    }

    /// `cellaris.wait(cap_id: i32, op_id: i64, timeout_ms: i64, out_buf_ptr: i32, out_buf_cap: i32, out_meta_ptr: i32) -> i32`
    pub fn wait(
        self: *Host,
        guest_mem: []u8,
        cap_id: i32,
        op_id_raw: i64,
        timeout_ms: i64,
        out_buf_ptr: i32,
        out_buf_cap: i32,
        out_meta_ptr: i32,
    ) i32 {
        const cap = self.getCap(cap_id) orelse return @intFromEnum(AbiStatus.invalid_cap);
        const out_buf = sliceGuest(guest_mem, out_buf_ptr, out_buf_cap) orelse return @intFromEnum(AbiStatus.invalid_memory);
        const out_meta = sliceGuest(guest_mem, out_meta_ptr, 12) orelse return @intFromEnum(AbiStatus.invalid_memory);
        const op_id: wire.OperationId = @bitCast(op_id_raw);

        if (comptime pal.is_hosted) {
            const timeout: std.Io.Timeout = if (timeout_ms < 0)
                .none
            else
                .{ .duration = .{ .raw = std.Io.Duration.fromMilliseconds(timeout_ms), .clock = .awake } };

            switch (cap.target) {
                .connection => |conn| {
                    const outcome = conn.wait(op_id, timeout) catch |err| return @intFromEnum(switch (err) {
                        error.Timeout => AbiStatus.timeout,
                        error.Canceled => AbiStatus.canceled,
                        error.UnknownOperation => AbiStatus.unknown_operation,
                    });
                    return writeOutcome(conn.gpa, outcome, out_buf, out_meta);
                },
                .local => |loc| return waitLocal(loc, op_id, out_buf, out_meta),
                .async_local => |ae| return waitAsyncLocal(ae, op_id, out_buf, out_meta),
            }
        } else {
            switch (cap.target) {
                .local => |loc| return waitLocal(loc, op_id, out_buf, out_meta),
                .async_local => |ae| return waitAsyncLocal(ae, op_id, out_buf, out_meta),
            }
        }
    }

    fn waitLocal(loc: *LocalEndpoint, op_id: wire.OperationId, out_buf: []u8, out_meta: []u8) i32 {
        const outcome = loc.wait(op_id) catch |err| return @intFromEnum(switch (err) {
            error.Timeout => AbiStatus.timeout,
            error.Canceled => AbiStatus.canceled,
            error.UnknownOperation => AbiStatus.unknown_operation,
        });
        return writeOutcome(loc.gpa, outcome, out_buf, out_meta);
    }

    fn waitAsyncLocal(ae: AsyncEndpoint, op_id: wire.OperationId, out_buf: []u8, out_meta: []u8) i32 {
        return switch (ae.tryWaitFn(ae.ctx, op_id)) {
            .pending => @intFromEnum(AbiStatus.timeout),
            .err => |st| @intFromEnum(st),
            .ready => |outcome| writeOutcome(ae.gpa, outcome, out_buf, out_meta),
        };
    }

    /// `cellaris.wait_any(cap_id: i32, timeout_ms: i64, out_op_id_ptr: i32) -> i32`
    pub fn waitAny(self: *Host, guest_mem: []u8, cap_id: i32, timeout_ms: i64, out_op_id_ptr: i32) i32 {
        const cap = self.getCap(cap_id) orelse return @intFromEnum(AbiStatus.invalid_cap);
        const out_id = sliceGuest(guest_mem, out_op_id_ptr, 8) orelse return @intFromEnum(AbiStatus.invalid_memory);

        const op_id = if (comptime pal.is_hosted) blk: {
            const timeout: std.Io.Timeout = if (timeout_ms < 0)
                .none
            else
                .{ .duration = .{ .raw = std.Io.Duration.fromMilliseconds(timeout_ms), .clock = .awake } };

            break :blk switch (cap.target) {
                .connection => |conn| conn.waitAny(timeout) catch |err| return @intFromEnum(switch (err) {
                    error.Timeout => AbiStatus.timeout,
                    error.Canceled => AbiStatus.canceled,
                    error.UnknownOperation => AbiStatus.unknown_operation,
                    error.NoOperations => AbiStatus.no_operations,
                }),
                .local => |loc| loc.waitAny() catch return @intFromEnum(AbiStatus.no_operations),
                .async_local => |ae| switch (ae.tryWaitAnyFn(ae.ctx)) {
                    .pending => return @intFromEnum(AbiStatus.timeout),
                    .err => |st| return @intFromEnum(st),
                    .ready => |id| id,
                },
            };
        } else blk: {
            break :blk switch (cap.target) {
                .local => |loc| loc.waitAny() catch return @intFromEnum(AbiStatus.no_operations),
                .async_local => |ae| switch (ae.tryWaitAnyFn(ae.ctx)) {
                    .pending => return @intFromEnum(AbiStatus.timeout),
                    .err => |st| return @intFromEnum(st),
                    .ready => |id| id,
                },
            };
        };

        std.mem.writeInt(u64, out_id[0..8], op_id, .little);
        return @intFromEnum(AbiStatus.ok);
    }

    /// `cellaris.abandon(cap_id: i32, op_id: i64) -> i32`
    pub fn abandon(self: *Host, cap_id: i32, op_id_raw: i64) i32 {
        const cap = self.getCap(cap_id) orelse return @intFromEnum(AbiStatus.invalid_cap);
        const op_id: wire.OperationId = @bitCast(op_id_raw);
        if (comptime pal.is_hosted) {
            switch (cap.target) {
                .connection => |conn| conn.abandon(op_id),
                .local => |loc| loc.abandon(op_id),
                .async_local => |ae| ae.abandonFn(ae.ctx, op_id),
            }
        } else {
            switch (cap.target) {
                .local => |loc| loc.abandon(op_id),
                .async_local => |ae| ae.abandonFn(ae.ctx, op_id),
            }
        }
        return @intFromEnum(AbiStatus.ok);
    }

    /// `cellaris.log(ptr: i32, len: i32) -> i32`
    pub fn logMsg(self: *Host, guest_mem: []u8, ptr: i32, len: i32) i32 {
        if (!self.options.log_enabled) return @intFromEnum(AbiStatus.log_disabled);
        const msg = sliceGuest(guest_mem, ptr, len) orelse return @intFromEnum(AbiStatus.invalid_memory);
        if (self.options.log_sink) |sink| {
            sink.writeFn(sink.ctx, msg);
        }
        if (comptime pal.is_hosted) {
            if (self.options.log_writer) |w| {
                w.writeAll(msg) catch {};
                w.writeByte('\n') catch {};
                w.flush() catch {};
            }
        }
        if (self.log_buf.items.len + msg.len + 1 <= self.options.log_max_bytes) {
            self.log_buf.appendSlice(self.gpa, msg) catch {};
            self.log_buf.append(self.gpa, '\n') catch {};
        }
        return @intFromEnum(AbiStatus.ok);
    }
};
