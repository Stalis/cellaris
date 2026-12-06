//! Layer B — client-side endpoint runtime (interface-agnostic).
//!
//! Concurrency model:
//! * One reader task per connection (`Io.concurrent`, an OS thread under
//!   `Io.Threaded`) decodes incoming frames and updates the pending table.
//! * Submitters write frames directly under `write_mutex`. Submission never
//!   waits for the operation; it may block only on socket send-buffer space
//!   (transport availability).
//! * Waiters sleep on `cond` (futex-backed) and are woken by the reader.
//! * The pending table has a fixed capacity (`max_outstanding`); a full table
//!   rejects submission with `error.TooManyOutstanding` (explicit backpressure).
//!
//! Local operation states vs wire events:
//!   pending_submission, submitted, cancelled, outcome_unknown  — local only
//!   accepted, completed, failed — driven by ACCEPTED / COMPLETION / FAILURE
const std = @import("std");
const Io = std.Io;
const net = Io.net;
const wire = @import("../protocols/core/wire.zig");
const auth = @import("../protocols/core/auth.zig");
const transport = @import("../transports/transport.zig");
const log = std.log.scoped(.dsos_client);

pub const State = enum {
    free,
    /// Slot reserved, frame being written to the transport.
    pending_submission,
    /// Frame handed to the transport; no ACCEPTED yet.
    submitted,
    /// Provider queued the operation for execution.
    accepted,
    completed,
    failed,
    /// Caller abandoned the operation locally. NOT a rollback: the provider
    /// may still execute it; the result is discarded on arrival.
    cancelled,
    /// Transport broke after the request may have reached the provider.
    /// The operation may or may not have been executed.
    outcome_unknown,

    pub fn isTerminal(s: State) bool {
        return switch (s) {
            .completed, .failed, .outcome_unknown => true,
            else => false,
        };
    }
};

pub const Completion = struct {
    /// Owned; free with `deinit` using the connection's allocator.
    payload: []u8,

    pub fn deinit(c: Completion, gpa: std.mem.Allocator) void {
        gpa.free(c.payload);
    }
};

pub const Outcome = union(enum) {
    completed: Completion,
    /// `accepted == false` means the provider rejected the request before
    /// execution (safe to resubmit); `true` means it executed and failed.
    failed: struct { code: wire.ErrorCode, accepted: bool },
    outcome_unknown,
};

pub const Options = struct {
    max_outstanding: u16 = 64,
    /// 0 picks a random endpoint id.
    local_endpoint: wire.EndpointId = 0,
};

pub const SubmitError = error{ Disconnected, TooManyOutstanding, PayloadTooLarge };
pub const WaitError = error{ Timeout, Canceled, UnknownOperation };

const Slot = struct {
    state: State = .free,
    id: wire.OperationId = 0,
    interface: wire.InterfaceId = @enumFromInt(0),
    opcode: u16 = 0,
    accepted: bool = false,
    /// Already returned by `waitAny`.
    reported: bool = false,
    /// Order in which the operation reached a terminal state.
    done_seq: u64 = 0,
    code: wire.ErrorCode = .internal_error,
    payload: []u8 = &.{},
};

pub const Connection = struct {
    gpa: std.mem.Allocator,
    io: Io,
    stream: net.Stream,
    backend: []const u8,
    local: wire.EndpointId,
    remote: wire.EndpointId,

    /// Protects everything below up to `write_mutex`.
    mutex: Io.Mutex = .init,
    cond: Io.Condition = .init,
    slots: []Slot,
    next_seq: u64 = 1,
    done_counter: u64 = 0,
    closed: bool = false,
    notifications: u32 = 0,
    last_notification: ?wire.NotificationCode = null,

    write_mutex: Io.Mutex = .init,
    writer: net.Stream.Writer = undefined,
    write_buf: [4096]u8 = undefined,

    reader_future: Io.Future(void) = undefined,
    read_buf: [16 * 1024]u8 = undefined,
    payload_buf: [wire.max_payload_len]u8 = undefined,

    pub fn connect(gpa: std.mem.Allocator, io: Io, endpoint: transport.Endpoint, options: Options) !*Connection {
        std.debug.assert(options.max_outstanding > 0);
        const slots = try gpa.alloc(Slot, options.max_outstanding);
        errdefer gpa.free(slots);
        @memset(slots, .{});
        const c = try gpa.create(Connection);
        errdefer gpa.destroy(c);
        var local = options.local_endpoint;
        while (local == 0) io.random(std.mem.asBytes(&local));

        const stream = try endpoint.address.connect(io);
        errdefer stream.close(io);
        c.* = .{
            .gpa = gpa,
            .io = io,
            .stream = stream,
            .backend = endpoint.address.backendName(),
            .local = local,
            .remote = endpoint.id,
            .slots = slots,
        };
        c.writer = stream.writer(io, &c.write_buf);
        c.reader_future = try io.concurrent(readerLoop, .{c});
        log.info("connected ep={x} -> ep={x} via {s} ({f})", .{ local, endpoint.id, c.backend, endpoint.address });
        return c;
    }

    /// Tears down the connection. In-flight operations become
    /// `outcome_unknown`; all buffers are freed. Must not race other calls.
    pub fn close(c: *Connection) void {
        const io = c.io;
        c.stream.shutdown(io, .both) catch {};
        c.reader_future.cancel(io);
        c.mutex.lockUncancelable(io);
        for (c.slots) |*s| c.gpa.free(s.payload);
        c.gpa.free(c.slots);
        c.mutex.unlock(io);
        c.stream.close(io);
        c.gpa.destroy(c);
    }

    /// Sends a REQUEST and returns its correlation id without waiting for
    /// acceptance or completion.
    pub fn submit(
        c: *Connection,
        interface: wire.InterfaceId,
        interface_version: u16,
        opcode: u16,
        payload: []const u8,
    ) SubmitError!wire.OperationId {
        if (payload.len > wire.max_payload_len) return error.PayloadTooLarge;
        const io = c.io;

        c.mutex.lockUncancelable(io);
        if (c.closed) {
            c.mutex.unlock(io);
            return error.Disconnected;
        }
        const index = for (c.slots, 0..) |s, i| {
            if (s.state == .free) break i;
        } else {
            c.mutex.unlock(io);
            return error.TooManyOutstanding;
        };
        const id: wire.OperationId = (c.next_seq << 16) | index;
        c.next_seq += 1;
        c.slots[index] = .{ .state = .pending_submission, .id = id, .interface = interface, .opcode = opcode };
        c.mutex.unlock(io);

        log.info("SUBMIT    op={x} ep={x}->{x} via {s} iface={d} opcode={d} len={d}", .{
            id, c.local, c.remote, c.backend, @intFromEnum(interface), opcode, payload.len,
        });
        const header: wire.Header = .{
            .category = .request,
            .interface = interface,
            .interface_version = interface_version,
            .opcode = opcode,
            .operation_id = id,
            .source = c.local,
            .destination = c.remote,
            .payload_len = @intCast(payload.len),
        };
        c.write_mutex.lockUncancelable(io);
        const write_result = wire.writeFrame(&c.writer.interface, header, payload);
        c.write_mutex.unlock(io);

        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        const slot = &c.slots[index];
        if (write_result) |_| {
            if (slot.state == .pending_submission) slot.state = .submitted;
        } else |_| {
            // Some bytes may have reached the provider: unknown, not failed.
            if (slot.state == .pending_submission) c.finish(slot, .outcome_unknown);
            c.closed = true;
            c.stream.shutdown(io, .both) catch {};
            c.cond.broadcast(io);
        }
        return id;
    }

    /// Non-blocking state query; null if `id` is not tracked.
    pub fn poll(c: *Connection, id: wire.OperationId) ?State {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        const slot = c.lookup(id) orelse return null;
        return slot.state;
    }

    /// Blocks until `id` reaches a terminal state or `timeout` expires.
    /// On success the operation is released and its id becomes invalid.
    pub fn wait(c: *Connection, id: wire.OperationId, timeout: Io.Timeout) WaitError!Outcome {
        const io = c.io;
        const deadline = timeout.toDeadline(io);
        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        while (true) {
            const slot = c.lookup(id) orelse return error.UnknownOperation;
            if (slot.state == .cancelled) return error.UnknownOperation;
            if (slot.state.isTerminal()) {
                const outcome: Outcome = switch (slot.state) {
                    .completed => .{ .completed = .{ .payload = slot.payload } },
                    .failed => .{ .failed = .{ .code = slot.code, .accepted = slot.accepted } },
                    .outcome_unknown => .outcome_unknown,
                    else => unreachable,
                };
                slot.payload = &.{};
                slot.* = .{};
                return outcome;
            }
            try c.cond.waitTimeout(io, &c.mutex, deadline);
        }
    }

    /// Returns the id of the earliest-finished operation not yet reported,
    /// in completion order. Collect its result with `wait` (non-blocking then).
    pub fn waitAny(c: *Connection, timeout: Io.Timeout) (WaitError || error{NoOperations})!wire.OperationId {
        const io = c.io;
        const deadline = timeout.toDeadline(io);
        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        while (true) {
            var best: ?*Slot = null;
            var any_live = false;
            for (c.slots) |*s| {
                if (s.state == .free or s.state == .cancelled or s.reported) continue;
                any_live = true;
                if (s.state.isTerminal() and (best == null or s.done_seq < best.?.done_seq)) best = s;
            }
            if (best) |s| {
                s.reported = true;
                return s.id;
            }
            if (!any_live) return error.NoOperations;
            try c.cond.waitTimeout(io, &c.mutex, deadline);
        }
    }

    /// Stops tracking `id`. Does not roll anything back on the provider.
    pub fn abandon(c: *Connection, id: wire.OperationId) void {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        const slot = c.lookup(id) orelse return;
        if (slot.state.isTerminal()) c.release(slot) else if (slot.state != .cancelled) slot.state = .cancelled;
    }

    pub const AuthError = SubmitError || WaitError || error{
        PermissionDenied,
        UnsupportedOperation,
        ProtocolError,
        OutcomeUnknown,
    };

    /// Authenticates this connection session with a signed DSOS capability token.
    pub fn authenticate(c: *Connection, token: *const auth.Token, timeout: Io.Timeout) AuthError!void {
        var buf: [auth.max_encoded_len]u8 = undefined;
        const payload = auth.encodeToken(token, &buf) catch return error.PayloadTooLarge;
        const op_id = try c.submit(auth.interface_id, auth.version, @intFromEnum(auth.Opcode.authenticate), payload);
        const outcome = try c.wait(op_id, timeout);
        switch (outcome) {
            .completed => |comp| comp.deinit(c.gpa),
            .outcome_unknown => return error.OutcomeUnknown,
            .failed => |f| return switch (f.code) {
                .permission_denied => error.PermissionDenied,
                .unsupported_operation => error.UnsupportedOperation,
                else => error.ProtocolError,
            },
        }
    }

    pub fn isClosed(c: *Connection) bool {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return c.closed;
    }

    pub fn notificationCount(c: *Connection) u32 {
        c.mutex.lockUncancelable(c.io);
        defer c.mutex.unlock(c.io);
        return c.notifications;
    }

    fn lookup(c: *Connection, id: wire.OperationId) ?*Slot {
        const index: usize = @intCast(id & 0xffff);
        if (index >= c.slots.len) return null;
        const slot = &c.slots[index];
        if (slot.state == .free or slot.id != id) return null;
        return slot;
    }

    fn finish(c: *Connection, slot: *Slot, state: State) void {
        c.done_counter += 1;
        slot.state = state;
        slot.done_seq = c.done_counter;
    }

    fn release(c: *Connection, slot: *Slot) void {
        c.gpa.free(slot.payload);
        slot.* = .{};
    }

    fn readerLoop(c: *Connection) void {
        const io = c.io;
        var r = c.stream.reader(io, &c.read_buf);
        while (true) {
            const frame = wire.readFrame(&r.interface, &c.payload_buf) catch |err| {
                if (err != error.EndOfStream) log.warn("connection to ep={x} lost: {t}", .{ c.remote, err });
                break;
            };
            c.handleFrame(frame);
        }

        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        c.closed = true;
        for (c.slots) |*s| switch (s.state) {
            .pending_submission, .submitted, .accepted => {
                log.warn("UNKNOWN   op={x} ep={x} (disconnected while in flight)", .{ s.id, c.remote });
                c.finish(s, .outcome_unknown);
            },
            .cancelled => c.release(s),
            else => {},
        };
        c.cond.broadcast(io);
    }

    fn handleFrame(c: *Connection, frame: wire.Frame) void {
        const io = c.io;
        const h = frame.header;
        if (h.destination != c.local or h.source != c.remote) {
            log.warn("dropping misaddressed frame src={x} dst={x}", .{ h.source, h.destination });
            return;
        }
        switch (h.category) {
            .request => {
                log.warn("dropping unexpected REQUEST from ep={x}", .{h.source});
                return;
            },
            .notification => {
                const code: wire.NotificationCode = wire.decodeNotification(frame.payload) catch return;
                log.info("NOTIFY    ep={x} code={d}", .{ h.source, @intFromEnum(code) });
                c.mutex.lockUncancelable(io);
                defer c.mutex.unlock(io);
                c.notifications += 1;
                c.last_notification = code;
                c.cond.broadcast(io);
                return;
            },
            .accepted, .completion, .failure => {},
        }

        // Copy outside the lock; bounded by max_payload_len per completion
        // and by max_outstanding completions held at once.
        const owned: ?[]u8 = if (h.category == .completion) c.gpa.dupe(u8, frame.payload) catch null else &.{};
        const code: wire.ErrorCode = if (h.category == .failure)
            wire.decodeFailure(frame.payload) catch .malformed_message
        else
            .internal_error;

        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        const slot = c.lookup(h.operation_id) orelse {
            if (owned) |o| c.gpa.free(o);
            log.warn("dropping {t} for unknown op={x}", .{ h.category, h.operation_id });
            return;
        };
        switch (slot.state) {
            .pending_submission, .submitted, .accepted => {},
            .cancelled => {
                if (owned) |o| c.gpa.free(o);
                if (h.category != .accepted) c.release(slot);
                return;
            },
            else => {
                if (owned) |o| c.gpa.free(o);
                log.warn("dropping duplicate {t} for op={x}", .{ h.category, h.operation_id });
                return;
            },
        }
        if (h.interface != slot.interface or h.opcode != slot.opcode) {
            if (owned) |o| c.gpa.free(o);
            slot.code = .malformed_message;
            c.finish(slot, .failed);
            c.cond.broadcast(io);
            return;
        }
        switch (h.category) {
            .accepted => {
                slot.accepted = true;
                slot.state = .accepted;
                log.info("ACCEPTED  op={x} ep={x} via {s}", .{ h.operation_id, h.source, c.backend });
            },
            .completion => if (owned) |o| {
                slot.payload = o;
                c.finish(slot, .completed);
                log.info("COMPLETED op={x} ep={x} via {s} len={d}", .{ h.operation_id, h.source, c.backend, o.len });
            } else {
                slot.code = .resource_exhausted;
                c.finish(slot, .failed);
            },
            .failure => {
                slot.code = code;
                c.finish(slot, .failed);
                log.info("FAILED    op={x} ep={x} via {s} code={d}", .{ h.operation_id, h.source, c.backend, @intFromEnum(code) });
            },
            else => unreachable,
        }
        c.cond.broadcast(io);
    }
};
