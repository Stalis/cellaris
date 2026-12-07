//! Layer D — Asynchronous TCP Network Service implementing UNI v1 (`netd`).
//!
//! Exposed to sandboxed Cellaris guests via `exec_host.AsyncEndpoint`:
//!   * `LISTEN` validates scope authorization (e.g. `tcp:127.0.0.1:8080` or
//!     `tcp:127.0.0.1:` or `*`) and binds a TCP listener immediately.
//!   * `ACCEPT`, `RECV`, and `SEND` run asynchronously on an `Io.Group` so
//!     slow/idle network sockets NEVER block the guest goroutine scheduler.
//!   * Opaque `NetHandle`s use 48-bit generation counters + listener/conn tags.
const std = @import("std");
const Io = std.Io;
const net = Io.net;
const wire = @import("../../protocols/core/wire.zig");
const auth = @import("../../protocols/core/auth.zig");
const uni = @import("../../protocols/uni/v1.zig");
const client_rt = @import("../../runtime/client.zig");
const tcp = @import("../../transports/tcp/tcp.zig");
const exec_host = @import("../../exec/host.zig");

pub const Options = struct {
    max_listeners: u16 = 16,
    max_conns: u16 = 128,
    max_pending_ops: u16 = 256,
    principal: ?auth.Principal = null,
    require_auth: bool = false,
    /// Optional external atomic updated with the bound TCP port on `UNI.LISTEN`.
    bound_port_sink: ?*std.atomic.Value(u16) = null,
};

const OpState = enum { free, pending, completed, failed, abandoned };

const OpSlot = struct {
    state: OpState = .free,
    id: wire.OperationId = 0,
    reported: bool = false,
    done_seq: u64 = 0,
    code: wire.ErrorCode = .internal_error,
    payload: []u8 = &.{},
};

const ListenerSlot = struct {
    in_use: bool = false,
    closing: bool = false,
    active_ops: u32 = 0,
    generation: u48 = 1,
    server: net.Server = undefined,
};

const ConnSlot = struct {
    in_use: bool = false,
    closing: bool = false,
    active_ops: u32 = 0,
    generation: u48 = 1,
    stream: net.Stream = undefined,
};

const conn_tag_bit: u16 = 0x8000;

pub const NetService = struct {
    gpa: std.mem.Allocator,
    io: Io,
    options: Options,

    mutex: Io.Mutex = .init,
    ops: []OpSlot,
    next_op_seq: u64 = 1,
    done_counter: u64 = 0,

    listeners: []ListenerSlot,
    conns: []ConnSlot,
    io_group: Io.Group = .init,

    /// Most recently bound TCP port (atomic, handy for tests binding port 0).
    last_bound_port: std.atomic.Value(u16) = .init(0),

    pub fn init(gpa: std.mem.Allocator, io: Io, options: Options) !*NetService {
        const s = try gpa.create(NetService);
        errdefer gpa.destroy(s);

        const ops = try gpa.alloc(OpSlot, options.max_pending_ops);
        errdefer gpa.free(ops);
        @memset(ops, .{});

        const listeners = try gpa.alloc(ListenerSlot, options.max_listeners);
        errdefer gpa.free(listeners);
        @memset(listeners, .{});

        const conns = try gpa.alloc(ConnSlot, options.max_conns);
        errdefer gpa.free(conns);
        @memset(conns, .{});

        s.* = .{
            .gpa = gpa,
            .io = io,
            .options = options,
            .ops = ops,
            .listeners = listeners,
            .conns = conns,
        };
        return s;
    }

    pub fn deinit(self: *NetService) void {
        // Shut down active streams and cancel background accept/recv/send tasks.
        self.mutex.lockUncancelable(self.io);
        for (self.conns) |*c| {
            if (c.in_use) {
                c.closing = true;
                c.stream.shutdown(self.io, .both) catch {};
            }
        }
        for (self.listeners) |*l| {
            if (l.in_use) {
                l.closing = true;
            }
        }
        self.mutex.unlock(self.io);

        self.io_group.cancel(self.io);

        for (self.conns) |*c| {
            if (c.in_use) c.stream.close(self.io);
        }
        for (self.listeners) |*l| {
            if (l.in_use) l.server.deinit(self.io);
        }
        for (self.ops) |*op| {
            if (op.payload.len > 0) self.gpa.free(op.payload);
        }
        self.gpa.free(self.ops);
        self.gpa.free(self.listeners);
        self.gpa.free(self.conns);
        self.gpa.destroy(self);
    }

    pub fn asyncEndpoint(self: *NetService) exec_host.AsyncEndpoint {
        return .{
            .ctx = self,
            .gpa = self.gpa,
            .submitFn = submitCallback,
            .pollFn = pollCallback,
            .tryWaitFn = tryWaitCallback,
            .tryWaitAnyFn = tryWaitAnyCallback,
            .abandonFn = abandonCallback,
        };
    }

    pub fn allowsListen(principal: *const auth.Principal, host: []const u8, port: u16) bool {
        if (!principal.hasRight(.serve)) return false;
        const sc = principal.scope();
        if (std.mem.eql(u8, sc, "*")) return true;
        if (sc.len == 0) return false;
        var target_buf: [uni.max_addr_len + 16]u8 = undefined;
        const target = std.fmt.bufPrint(&target_buf, "tcp:{s}:{d}", .{ host, port }) catch return false;
        if (std.mem.eql(u8, target, sc)) return true;
        // Prefix ending in ':' (e.g. "tcp:127.0.0.1:") authorizes any port on that host.
        if (sc[sc.len - 1] == ':' and std.mem.startsWith(u8, target, sc)) return true;
        return false;
    }

    // -------------------------------------------------------------------------
    // AsyncEndpoint callbacks
    // -------------------------------------------------------------------------

    fn submitCallback(ctx: *anyopaque, opcode: u16, payload: []const u8) client_rt.SubmitError!wire.OperationId {
        const self: *NetService = @ptrCast(@alignCast(ctx));
        return self.handleSubmit(opcode, payload);
    }

    fn pollCallback(ctx: *anyopaque, id: wire.OperationId) ?exec_host.PollState {
        const self: *NetService = @ptrCast(@alignCast(ctx));
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const slot = self.lookupOpLocked(id) orelse return null;
        return switch (slot.state) {
            .free => null,
            .pending => .accepted,
            .completed => .completed,
            .failed => .failed,
            .abandoned => .cancelled,
        };
    }

    fn tryWaitCallback(ctx: *anyopaque, id: wire.OperationId) exec_host.TryWaitResult {
        const self: *NetService = @ptrCast(@alignCast(ctx));
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const slot = self.lookupOpLocked(id) orelse return .{ .err = .unknown_operation };
        switch (slot.state) {
            .pending => return .pending,
            .completed => {
                const outcome: client_rt.Outcome = .{ .completed = .{ .payload = slot.payload } };
                slot.payload = &.{};
                slot.* = .{};
                return .{ .ready = outcome };
            },
            .failed => {
                const outcome: client_rt.Outcome = .{ .failed = .{ .code = slot.code, .accepted = true } };
                slot.* = .{};
                return .{ .ready = outcome };
            },
            .free, .abandoned => return .{ .err = .unknown_operation },
        }
    }

    fn tryWaitAnyCallback(ctx: *anyopaque) exec_host.TryWaitAnyResult {
        const self: *NetService = @ptrCast(@alignCast(ctx));
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var best: ?*OpSlot = null;
        var any_live = false;
        for (self.ops) |*s| {
            if (s.state == .free or s.state == .abandoned or s.reported) continue;
            any_live = true;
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

    fn abandonCallback(ctx: *anyopaque, id: wire.OperationId) void {
        const self: *NetService = @ptrCast(@alignCast(ctx));
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const slot = self.lookupOpLocked(id) orelse return;
        if (slot.state == .pending) {
            slot.state = .abandoned;
        } else {
            if (slot.payload.len > 0) self.gpa.free(slot.payload);
            slot.* = .{};
        }
    }

    // -------------------------------------------------------------------------
    // Operation dispatch
    // -------------------------------------------------------------------------

    fn allocOpLocked(self: *NetService) client_rt.SubmitError!*OpSlot {
        const idx = for (self.ops, 0..) |s, i| {
            if (s.state == .free) break i;
        } else return error.TooManyOutstanding;
        const id: wire.OperationId = (self.next_op_seq << 16) | idx;
        self.next_op_seq += 1;
        self.ops[idx] = .{ .state = .pending, .id = id };
        return &self.ops[idx];
    }

    fn lookupOpLocked(self: *NetService, id: wire.OperationId) ?*OpSlot {
        const idx: usize = @intCast(id & 0xffff);
        if (idx >= self.ops.len) return null;
        const slot = &self.ops[idx];
        if (slot.state == .free or slot.id != id) return null;
        return slot;
    }

    fn completeOpLocked(self: *NetService, id: wire.OperationId, payload: []const u8) void {
        const slot = self.lookupOpLocked(id) orelse return;
        if (slot.state == .abandoned) {
            slot.* = .{};
            return;
        }
        if (slot.state != .pending) return;
        const owned: []u8 = if (payload.len > 0)
            self.gpa.dupe(u8, payload) catch {
                self.failOpLocked(id, .resource_exhausted);
                return;
            }
        else
            &.{};
        self.done_counter += 1;
        slot.payload = owned;
        slot.state = .completed;
        slot.done_seq = self.done_counter;
    }

    fn failOpLocked(self: *NetService, id: wire.OperationId, code: wire.ErrorCode) void {
        const slot = self.lookupOpLocked(id) orelse return;
        if (slot.state == .abandoned) {
            slot.* = .{};
            return;
        }
        if (slot.state != .pending) return;
        self.done_counter += 1;
        slot.code = code;
        slot.state = .failed;
        slot.done_seq = self.done_counter;
    }

    fn handleSubmit(self: *NetService, opcode: u16, payload: []const u8) client_rt.SubmitError!wire.OperationId {
        if (payload.len > wire.max_payload_len) return error.PayloadTooLarge;

        self.mutex.lockUncancelable(self.io);
        const slot = self.allocOpLocked() catch |err| {
            self.mutex.unlock(self.io);
            return err;
        };
        const op_id = slot.id;

        const req = uni.decodeRequest(opcode, payload) catch |err| {
            self.failOpLocked(op_id, uni.errorCode(err));
            self.mutex.unlock(self.io);
            return op_id;
        };

        switch (req) {
            .listen => |r| {
                if (self.options.principal) |*p| {
                    if (!allowsListen(p, r.host, r.port)) {
                        self.failOpLocked(op_id, .permission_denied);
                        self.mutex.unlock(self.io);
                        return op_id;
                    }
                } else if (self.options.require_auth) {
                    self.failOpLocked(op_id, .unauthenticated);
                    self.mutex.unlock(self.io);
                    return op_id;
                }

                const l_idx = for (self.listeners, 0..) |l, i| {
                    if (!l.in_use) break i;
                } else {
                    self.failOpLocked(op_id, .resource_exhausted);
                    self.mutex.unlock(self.io);
                    return op_id;
                };

                const ip = net.IpAddress.parse(r.host, r.port) catch {
                    self.failOpLocked(op_id, .invalid_argument);
                    self.mutex.unlock(self.io);
                    return op_id;
                };
                const srv = tcp.listen(self.io, ip) catch {
                    self.failOpLocked(op_id, .permission_denied);
                    self.mutex.unlock(self.io);
                    return op_id;
                };

                const bound_port = srv.socket.address.getPort();
                self.last_bound_port.store(bound_port, .release);
                if (self.options.bound_port_sink) |sink| sink.store(bound_port, .release);

                const ls = &self.listeners[l_idx];
                ls.in_use = true;
                ls.closing = false;
                ls.active_ops = 0;
                ls.server = srv;

                const raw_h: u64 = (@as(u64, ls.generation) << 16) | @as(u64, @intCast(l_idx + 1));
                var enc_buf: [16]u8 = undefined;
                const enc = uni.encodeResult(.{ .listen = .{
                    .listener = @enumFromInt(raw_h),
                    .bound_port = bound_port,
                } }, &enc_buf) catch unreachable;
                self.completeOpLocked(op_id, enc);
                self.mutex.unlock(self.io);
            },
            .accept => |r| {
                if (self.options.principal) |*p| {
                    if (!p.hasRight(.serve)) {
                        self.failOpLocked(op_id, .permission_denied);
                        self.mutex.unlock(self.io);
                        return op_id;
                    }
                }
                const l_idx = self.lookupListenerLocked(r.listener) orelse {
                    self.failOpLocked(op_id, .invalid_handle);
                    self.mutex.unlock(self.io);
                    return op_id;
                };
                self.listeners[l_idx].active_ops += 1;
                self.mutex.unlock(self.io);

                self.io_group.concurrent(self.io, acceptTask, .{ self, op_id, l_idx }) catch {
                    self.mutex.lockUncancelable(self.io);
                    self.listeners[l_idx].active_ops -= 1;
                    self.failOpLocked(op_id, .resource_exhausted);
                    self.mutex.unlock(self.io);
                };
            },
            .recv => |r| {
                if (self.options.principal) |*p| {
                    if (!p.hasRight(.read)) {
                        self.failOpLocked(op_id, .permission_denied);
                        self.mutex.unlock(self.io);
                        return op_id;
                    }
                }
                const c_idx = self.lookupConnLocked(r.conn) orelse {
                    self.failOpLocked(op_id, .invalid_handle);
                    self.mutex.unlock(self.io);
                    return op_id;
                };
                self.conns[c_idx].active_ops += 1;
                self.mutex.unlock(self.io);

                self.io_group.concurrent(self.io, recvTask, .{ self, op_id, c_idx, r.max_len }) catch {
                    self.mutex.lockUncancelable(self.io);
                    self.conns[c_idx].active_ops -= 1;
                    self.failOpLocked(op_id, .resource_exhausted);
                    self.mutex.unlock(self.io);
                };
            },
            .send => |r| {
                if (self.options.principal) |*p| {
                    if (!p.hasRight(.write)) {
                        self.failOpLocked(op_id, .permission_denied);
                        self.mutex.unlock(self.io);
                        return op_id;
                    }
                }
                const c_idx = self.lookupConnLocked(r.conn) orelse {
                    self.failOpLocked(op_id, .invalid_handle);
                    self.mutex.unlock(self.io);
                    return op_id;
                };
                const data_copy = self.gpa.dupe(u8, r.data) catch {
                    self.failOpLocked(op_id, .resource_exhausted);
                    self.mutex.unlock(self.io);
                    return op_id;
                };
                self.conns[c_idx].active_ops += 1;
                self.mutex.unlock(self.io);

                self.io_group.concurrent(self.io, sendTask, .{ self, op_id, c_idx, data_copy }) catch {
                    self.gpa.free(data_copy);
                    self.mutex.lockUncancelable(self.io);
                    self.conns[c_idx].active_ops -= 1;
                    self.failOpLocked(op_id, .resource_exhausted);
                    self.mutex.unlock(self.io);
                };
            },
            .close => |r| {
                const raw = @intFromEnum(r.handle);
                const low: u16 = @intCast(raw & 0xffff);
                if ((low & conn_tag_bit) != 0) {
                    const c_idx = self.lookupConnLocked(r.handle) orelse {
                        self.failOpLocked(op_id, .invalid_handle);
                        self.mutex.unlock(self.io);
                        return op_id;
                    };
                    const cs = &self.conns[c_idx];
                    cs.closing = true;
                    cs.generation +%= 1;
                    cs.stream.shutdown(self.io, .both) catch {};
                    if (cs.active_ops == 0) {
                        cs.stream.close(self.io);
                        cs.in_use = false;
                    }
                } else {
                    const l_idx = self.lookupListenerLocked(r.handle) orelse {
                        self.failOpLocked(op_id, .invalid_handle);
                        self.mutex.unlock(self.io);
                        return op_id;
                    };
                    const ls = &self.listeners[l_idx];
                    ls.closing = true;
                    ls.generation +%= 1;
                    if (ls.active_ops == 0) {
                        ls.server.deinit(self.io);
                        ls.in_use = false;
                    }
                }
                self.completeOpLocked(op_id, &.{});
                self.mutex.unlock(self.io);
            },
        }
        return op_id;
    }

    fn lookupListenerLocked(self: *const NetService, h: uni.NetHandle) ?usize {
        const raw = @intFromEnum(h);
        if (raw == 0) return null;
        const low: u16 = @intCast(raw & 0xffff);
        if ((low & conn_tag_bit) != 0 or low == 0 or low > self.listeners.len) return null;
        const idx = low - 1;
        const ls = &self.listeners[idx];
        if (!ls.in_use or ls.closing) return null;
        if (ls.generation != @as(u48, @intCast(raw >> 16))) return null;
        return idx;
    }

    fn lookupConnLocked(self: *const NetService, h: uni.NetHandle) ?usize {
        const raw = @intFromEnum(h);
        if (raw == 0) return null;
        const low: u16 = @intCast(raw & 0xffff);
        if ((low & conn_tag_bit) == 0) return null;
        const idx_1 = low & ~conn_tag_bit;
        if (idx_1 == 0 or idx_1 > self.conns.len) return null;
        const idx = idx_1 - 1;
        const cs = &self.conns[idx];
        if (!cs.in_use or cs.closing) return null;
        if (cs.generation != @as(u48, @intCast(raw >> 16))) return null;
        return idx;
    }

    // -------------------------------------------------------------------------
    // Background non-blocking I/O tasks
    // -------------------------------------------------------------------------

    fn acceptTask(self: *NetService, op_id: wire.OperationId, l_idx: usize) void {
        const io = self.io;
        const srv_ptr = &self.listeners[l_idx].server;

        const stream = srv_ptr.accept(io) catch {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            self.failOpLocked(op_id, .internal_error);
            self.releaseListenerOpLocked(l_idx);
            return;
        };
        tcp.setNoDelay(stream);

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        defer self.releaseListenerOpLocked(l_idx);

        const c_idx = for (self.conns, 0..) |c, i| {
            if (!c.in_use) break i;
        } else {
            stream.close(io);
            self.failOpLocked(op_id, .resource_exhausted);
            return;
        };

        const cs = &self.conns[c_idx];
        cs.in_use = true;
        cs.closing = false;
        cs.active_ops = 0;
        cs.stream = stream;

        const raw_h: u64 = (@as(u64, cs.generation) << 16) | @as(u64, conn_tag_bit | @as(u16, @intCast(c_idx + 1)));
        var peer_buf: [uni.max_addr_len]u8 = undefined;
        const peer_str = std.fmt.bufPrint(&peer_buf, "{f}", .{stream.socket.address}) catch "peer";

        var enc_buf: [uni.max_addr_len + 16]u8 = undefined;
        const enc = uni.encodeResult(.{ .accept = .{
            .conn = @enumFromInt(raw_h),
            .peer = peer_str,
        } }, &enc_buf) catch {
            self.failOpLocked(op_id, .internal_error);
            return;
        };
        self.completeOpLocked(op_id, enc);
    }

    fn recvTask(self: *NetService, op_id: wire.OperationId, c_idx: usize, max_len: u32) void {
        const io = self.io;
        const stream = self.conns[c_idx].stream;
        var read_buf: [uni.max_io_len]u8 = undefined;
        const slice = read_buf[0..@min(max_len, uni.max_io_len)];
        var iov = [_][]u8{slice};

        const n = stream.read(io, &iov) catch {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            var enc_buf: [16]u8 = undefined;
            const enc = uni.encodeResult(.{ .recv = .{ .eof = true, .data = &.{} } }, &enc_buf) catch unreachable;
            self.completeOpLocked(op_id, enc);
            self.releaseConnOpLocked(c_idx);
            return;
        };

        var enc_buf: [uni.max_io_len + 16]u8 = undefined;
        const enc = uni.encodeResult(.{ .recv = .{
            .eof = (n == 0),
            .data = slice[0..n],
        } }, &enc_buf) catch {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            self.failOpLocked(op_id, .internal_error);
            self.releaseConnOpLocked(c_idx);
            return;
        };

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.completeOpLocked(op_id, enc);
        self.releaseConnOpLocked(c_idx);
    }

    fn sendTask(self: *NetService, op_id: wire.OperationId, c_idx: usize, data: []u8) void {
        defer self.gpa.free(data);
        const io = self.io;
        const stream = self.conns[c_idx].stream;
        var write_buf: [4096]u8 = undefined;
        var w = stream.writer(io, &write_buf);

        const ok = blk: {
            w.interface.writeAll(data) catch break :blk false;
            w.interface.flush() catch break :blk false;
            break :blk true;
        };

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        defer self.releaseConnOpLocked(c_idx);

        if (!ok) {
            self.failOpLocked(op_id, .internal_error);
            return;
        }
        var enc_buf: [8]u8 = undefined;
        const enc = uni.encodeResult(.{ .send = @intCast(data.len) }, &enc_buf) catch unreachable;
        self.completeOpLocked(op_id, enc);
    }

    fn releaseListenerOpLocked(self: *NetService, l_idx: usize) void {
        const ls = &self.listeners[l_idx];
        ls.active_ops -= 1;
        if (ls.closing and ls.active_ops == 0 and ls.in_use) {
            ls.server.deinit(self.io);
            ls.in_use = false;
        }
    }

    fn releaseConnOpLocked(self: *NetService, c_idx: usize) void {
        const cs = &self.conns[c_idx];
        cs.active_ops -= 1;
        if (cs.closing and cs.active_ops == 0 and cs.in_use) {
            cs.stream.close(self.io);
            cs.in_use = false;
        }
    }
};
