//! Layer D — Unified Console Service implementing UConI v1.
//!
//! Supports two backends:
//!   * `.stdio`  — live interactive terminal (`stdin` / `stdout`), with async
//!                 background `READ_LINE` so the guest scheduler stays responsive.
//!   * `.memory` — scripted input & captured output buffer for deterministic
//!                 automated testing (and a direct model for bare-metal UART).
const std = @import("std");
const Io = std.Io;
const wire = @import("../../protocols/core/wire.zig");
const auth = @import("../../protocols/core/auth.zig");
const uconi = @import("../../protocols/uconi/v1.zig");
const client_rt = @import("../../runtime/client.zig");
const exec_host = @import("../../exec/host.zig");

pub const Backend = union(enum) {
    stdio,
    memory: []const u8,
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

pub const ConsoleSession = struct {
    service: *ConsoleService,
    gpa: std.mem.Allocator,
    principal: auth.Principal,
    mutex: Io.Mutex = .init,
    ops: []OpSlot,
    next_seq: u64 = 1,
    done_counter: u64 = 0,
    io_group: Io.Group = .init,

    pub fn deinit(self: *ConsoleSession) void {
        self.io_group.cancel(self.service.io);
        for (self.ops) |*op| {
            if (op.payload.len > 0) self.gpa.free(op.payload);
        }
        self.gpa.free(self.ops);
        self.gpa.destroy(self);
    }

    pub fn asyncEndpoint(self: *ConsoleSession) exec_host.AsyncEndpoint {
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
        const self: *ConsoleSession = @ptrCast(@alignCast(ctx));
        return self.handleSubmit(opcode, payload);
    }

    fn pollCb(ctx: *anyopaque, id: wire.OperationId) ?exec_host.PollState {
        const self: *ConsoleSession = @ptrCast(@alignCast(ctx));
        self.mutex.lockUncancelable(self.service.io);
        defer self.mutex.unlock(self.service.io);
        const slot = self.lookupOpLocked(id) orelse return null;
        return switch (slot.state) {
            .free => null,
            .pending => .accepted,
            .completed => .completed,
            .failed => .failed,
            .abandoned => .cancelled,
        };
    }

    fn tryWaitCb(ctx: *anyopaque, id: wire.OperationId) exec_host.TryWaitResult {
        const self: *ConsoleSession = @ptrCast(@alignCast(ctx));
        self.mutex.lockUncancelable(self.service.io);
        defer self.mutex.unlock(self.service.io);
        const slot = self.lookupOpLocked(id) orelse return .{ .err = .unknown_operation };
        switch (slot.state) {
            .pending => return .pending,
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
        const self: *ConsoleSession = @ptrCast(@alignCast(ctx));
        self.mutex.lockUncancelable(self.service.io);
        defer self.mutex.unlock(self.service.io);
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

    fn abandonCb(ctx: *anyopaque, id: wire.OperationId) void {
        const self: *ConsoleSession = @ptrCast(@alignCast(ctx));
        self.mutex.lockUncancelable(self.service.io);
        defer self.mutex.unlock(self.service.io);
        const slot = self.lookupOpLocked(id) orelse return;
        if (slot.state == .pending) {
            slot.state = .abandoned;
        } else {
            if (slot.payload.len > 0) self.gpa.free(slot.payload);
            slot.* = .{};
        }
    }

    fn allocOpLocked(self: *ConsoleSession) client_rt.SubmitError!*OpSlot {
        const idx = for (self.ops, 0..) |s, i| {
            if (s.state == .free) break i;
        } else return error.TooManyOutstanding;
        const id: wire.OperationId = (self.next_seq << 16) | idx;
        self.next_seq += 1;
        self.ops[idx] = .{ .state = .pending, .id = id };
        return &self.ops[idx];
    }

    fn lookupOpLocked(self: *ConsoleSession, id: wire.OperationId) ?*OpSlot {
        const idx: usize = @intCast(id & 0xffff);
        if (idx >= self.ops.len) return null;
        const s = &self.ops[idx];
        if (s.state == .free or s.id != id) return null;
        return s;
    }

    fn completeOpLocked(self: *ConsoleSession, id: wire.OperationId, payload: []const u8) void {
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

    fn failOpLocked(self: *ConsoleSession, id: wire.OperationId, code: wire.ErrorCode) void {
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

    fn handleSubmit(self: *ConsoleSession, opcode: u16, payload: []const u8) client_rt.SubmitError!wire.OperationId {
        if (payload.len > wire.max_payload_len) return error.PayloadTooLarge;
        const io = self.service.io;

        self.mutex.lockUncancelable(io);
        const slot = self.allocOpLocked() catch |err| {
            self.mutex.unlock(io);
            return err;
        };
        const op_id = slot.id;

        const req = uconi.decodeRequest(opcode, payload) catch |err| {
            self.failOpLocked(op_id, uconi.errorCode(err));
            self.mutex.unlock(io);
            return op_id;
        };

        switch (req) {
            .write => |r| {
                if (!self.principal.hasRight(.write)) {
                    self.failOpLocked(op_id, .permission_denied);
                    self.mutex.unlock(io);
                    return op_id;
                }
                self.service.writeOutput(r.data);
                var enc_buf: [8]u8 = undefined;
                const enc = uconi.encodeResult(.{ .write = @intCast(r.data.len) }, &enc_buf) catch unreachable;
                self.completeOpLocked(op_id, enc);
                self.mutex.unlock(io);
            },
            .read_line => |r| {
                if (!self.principal.hasRight(.read)) {
                    self.failOpLocked(op_id, .permission_denied);
                    self.mutex.unlock(io);
                    return op_id;
                }
                if (self.service.isMemory()) {
                    var line_buf: [uconi.max_io_len]u8 = undefined;
                    const res = self.service.readMemoryLine(line_buf[0..@min(r.max_len, uconi.max_io_len)]);
                    var enc_buf: [uconi.max_io_len + 16]u8 = undefined;
                    const enc = uconi.encodeResult(.{ .read_line = .{
                        .eof = res.eof,
                        .line = line_buf[0..res.len],
                    } }, &enc_buf) catch unreachable;
                    self.completeOpLocked(op_id, enc);
                    self.mutex.unlock(io);
                } else {
                    self.mutex.unlock(io);
                    self.io_group.concurrent(io, stdioReadLineTask, .{ self, op_id, r.max_len }) catch {
                        self.mutex.lockUncancelable(io);
                        self.failOpLocked(op_id, .resource_exhausted);
                        self.mutex.unlock(io);
                    };
                }
            },
        }
        return op_id;
    }

    fn stdioReadLineTask(self: *ConsoleSession, op_id: wire.OperationId, max_len: u32) void {
        const io = self.service.io;
        var line_buf: [uconi.max_io_len]u8 = undefined;
        const cap = @min(max_len, uconi.max_io_len);
        const res = self.service.readStdioLine(line_buf[0..cap]);

        var enc_buf: [uconi.max_io_len + 16]u8 = undefined;
        const enc = uconi.encodeResult(.{ .read_line = .{
            .eof = res.eof,
            .line = line_buf[0..res.len],
        } }, &enc_buf) catch {
            self.mutex.lockUncancelable(io);
            self.failOpLocked(op_id, .internal_error);
            self.mutex.unlock(io);
            return;
        };

        self.mutex.lockUncancelable(io);
        self.completeOpLocked(op_id, enc);
        self.mutex.unlock(io);
    }
};

pub const ConsoleService = struct {
    gpa: std.mem.Allocator,
    io: Io,
    backend_is_mem: bool,

    mutex: Io.Mutex = .init,
    in_script: []u8 = &.{},
    in_pos: usize = 0,
    out_buf: std.ArrayListUnmanaged(u8) = .empty,

    pub fn init(gpa: std.mem.Allocator, io: Io, backend: Backend) !*ConsoleService {
        const s = try gpa.create(ConsoleService);
        errdefer gpa.destroy(s);
        switch (backend) {
            .stdio => {
                s.* = .{ .gpa = gpa, .io = io, .backend_is_mem = false };
            },
            .memory => |script| {
                const copy = try gpa.dupe(u8, script);
                s.* = .{ .gpa = gpa, .io = io, .backend_is_mem = true, .in_script = copy };
            },
        }
        return s;
    }

    pub fn deinit(self: *ConsoleService) void {
        if (self.in_script.len > 0) self.gpa.free(self.in_script);
        self.out_buf.deinit(self.gpa);
        self.gpa.destroy(self);
    }

    pub fn openSession(self: *ConsoleService, principal: auth.Principal) !*ConsoleSession {
        const sess = try self.gpa.create(ConsoleSession);
        errdefer self.gpa.destroy(sess);
        const ops = try self.gpa.alloc(OpSlot, 32);
        @memset(ops, .{});
        sess.* = .{
            .service = self,
            .gpa = self.gpa,
            .principal = principal,
            .ops = ops,
        };
        return sess;
    }

    pub fn capturedOutput(self: *ConsoleService, gpa: std.mem.Allocator) ![]u8 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return gpa.dupe(u8, self.out_buf.items);
    }

    fn isMemory(self: *const ConsoleService) bool {
        return self.backend_is_mem;
    }

    fn writeOutput(self: *ConsoleService, data: []const u8) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.backend_is_mem) {
            self.out_buf.appendSlice(self.gpa, data) catch {};
        } else {
            var wbuf: [1024]u8 = undefined;
            var w = Io.File.stdout().writer(self.io, &wbuf);
            w.interface.writeAll(data) catch {};
            w.interface.flush() catch {};
        }
    }

    const LineRes = struct { len: usize, eof: bool };

    fn readMemoryLine(self: *ConsoleService, out: []u8) LineRes {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.in_pos >= self.in_script.len) return .{ .len = 0, .eof = true };
        const rest = self.in_script[self.in_pos..];
        const nl = std.mem.indexOfScalar(u8, rest, '\n');
        const raw_line = if (nl) |i| rest[0..i] else rest;
        self.in_pos += if (nl) |i| i + 1 else rest.len;

        const trimmed = if (raw_line.len > 0 and raw_line[raw_line.len - 1] == '\r')
            raw_line[0 .. raw_line.len - 1]
        else
            raw_line;
        const n = @min(trimmed.len, out.len);
        @memcpy(out[0..n], trimmed[0..n]);
        return .{ .len = n, .eof = false };
    }

    fn readStdioLine(self: *ConsoleService, out: []u8) LineRes {
        var rbuf: [1]u8 = undefined;
        var r = Io.File.stdin().reader(self.io, &rbuf);
        var len: usize = 0;
        while (true) {
            const b = r.interface.takeByte() catch |err| {
                if (err == error.EndOfStream) {
                    return if (len == 0) .{ .len = 0, .eof = true } else .{ .len = len, .eof = false };
                }
                return .{ .len = 0, .eof = true };
            };
            if (b == '\n') break;
            if (b == '\r') continue;
            if (len < out.len) {
                out[len] = b;
                len += 1;
            }
        }
        return .{ .len = len, .eof = false };
    }
};
