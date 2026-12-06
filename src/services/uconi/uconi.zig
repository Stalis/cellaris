//! Layer D — Unified Console Service implementing UConI v1.
//!
//! Supports three backends:
//!   * `.memory`      — scripted input & captured output buffer (deterministic tests).
//!   * `.char_device` — non-blocking character device (bare-metal PL011 UART) with
//!                      line buffering, backspace editing, and local echo driven by
//!                      `pollInput()` in the single-loop kernel (zero threads).
//!   * `.stdio`       — hosted interactive terminal (`stdin` / `stdout`), compiled
//!                      only on hosted OS builds.
const std = @import("std");
const pal = @import("../../pal/pal.zig");
const wire = @import("../../protocols/core/wire.zig");
const outcome_mod = @import("../../protocols/core/outcome.zig");
const auth = @import("../../protocols/core/auth.zig");
const uconi = @import("../../protocols/uconi/v1.zig");
const exec_host = @import("../../exec/host.zig");

pub const CharDevice = struct {
    ctx: *anyopaque,
    writeFn: *const fn (ctx: *anyopaque, data: []const u8) void,
    tryReadByteFn: *const fn (ctx: *anyopaque) ?u8,
    echo: bool = true,
};

pub const Backend = if (pal.is_hosted) union(enum) {
    stdio,
    memory: []const u8,
    char_device: CharDevice,
} else union(enum) {
    memory: []const u8,
    char_device: CharDevice,
};

const BackendKind = enum { memory, char_device, stdio };

const OpState = enum { free, pending, completed, failed, abandoned };

const OpSlot = struct {
    state: OpState = .free,
    id: wire.OperationId = 0,
    reported: bool = false,
    done_seq: u64 = 0,
    code: wire.ErrorCode = .internal_error,
    payload: []u8 = &.{},
    read_max_len: u32 = 0,
};

pub const ConsoleSession = struct {
    service: *ConsoleService,
    gpa: std.mem.Allocator,
    principal: auth.Principal,
    mutex: pal.Mutex = .init,
    ops: []OpSlot,
    next_seq: u64 = 1,
    done_counter: u64 = 0,
    io_group: if (pal.is_hosted) std.Io.Group else void = if (pal.is_hosted) .init else {},

    pub fn deinit(self: *ConsoleSession) void {
        if (comptime pal.is_hosted) {
            if (self.service.host_io) |io| {
                self.io_group.cancel(io);
            }
        }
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

    fn pollPendingCharReadsLocked(self: *ConsoleSession) void {
        if (self.service.kind != .char_device) return;
        for (self.ops) |*slot| {
            if (slot.state != .pending) continue;
            if (self.service.popReadyLine(slot.read_max_len)) |line_res| {
                defer if (line_res.owned) self.service.gpa.free(line_res.bytes);
                const enc = self.gpa.alloc(u8, line_res.bytes.len + 16) catch {
                    self.failOpLocked(slot.id, .resource_exhausted);
                    continue;
                };
                defer self.gpa.free(enc);
                const written = uconi.encodeResult(.{ .read_line = .{
                    .eof = line_res.eof,
                    .line = line_res.bytes,
                } }, enc) catch {
                    self.failOpLocked(slot.id, .internal_error);
                    continue;
                };
                self.completeOpLocked(slot.id, written);
            }
        }
    }

    fn submitCb(ctx: *anyopaque, opcode: u16, payload: []const u8) outcome_mod.SubmitError!wire.OperationId {
        const self: *ConsoleSession = @ptrCast(@alignCast(ctx));
        return self.handleSubmit(opcode, payload);
    }

    fn pollCb(ctx: *anyopaque, id: wire.OperationId) ?exec_host.PollState {
        const self: *ConsoleSession = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        self.pollPendingCharReadsLocked();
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
        self.mutex.lock();
        defer self.mutex.unlock();
        self.pollPendingCharReadsLocked();
        const slot = self.lookupOpLocked(id) orelse return .{ .err = .unknown_operation };
        switch (slot.state) {
            .pending => return .pending,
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
        const self: *ConsoleSession = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        self.pollPendingCharReadsLocked();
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
        self.mutex.lock();
        defer self.mutex.unlock();
        const slot = self.lookupOpLocked(id) orelse return;
        if (slot.state == .pending) {
            slot.state = .abandoned;
        } else {
            if (slot.payload.len > 0) self.gpa.free(slot.payload);
            slot.* = .{};
        }
    }

    fn allocOpLocked(self: *ConsoleSession) outcome_mod.SubmitError!*OpSlot {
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

    fn handleSubmit(self: *ConsoleSession, opcode: u16, payload: []const u8) outcome_mod.SubmitError!wire.OperationId {
        if (payload.len > wire.max_payload_len) return error.PayloadTooLarge;

        self.mutex.lock();
        const slot = self.allocOpLocked() catch |err| {
            self.mutex.unlock();
            return err;
        };
        const op_id = slot.id;

        const req = uconi.decodeRequest(opcode, payload) catch |err| {
            self.failOpLocked(op_id, uconi.errorCode(err));
            self.mutex.unlock();
            return op_id;
        };

        switch (req) {
            .write => |r| {
                if (!self.principal.hasRight(.write)) {
                    self.failOpLocked(op_id, .permission_denied);
                    self.mutex.unlock();
                    return op_id;
                }
                self.service.writeOutput(r.data);
                var enc_buf: [8]u8 = undefined;
                const enc = uconi.encodeResult(.{ .write = @intCast(r.data.len) }, &enc_buf) catch unreachable;
                self.completeOpLocked(op_id, enc);
                self.mutex.unlock();
            },
            .read_line => |r| {
                if (!self.principal.hasRight(.read)) {
                    self.failOpLocked(op_id, .permission_denied);
                    self.mutex.unlock();
                    return op_id;
                }
                switch (self.service.kind) {
                    .memory => {
                        const cap = @min(r.max_len, uconi.max_io_len);
                        const line_buf = self.gpa.alloc(u8, cap) catch {
                            self.failOpLocked(op_id, .resource_exhausted);
                            self.mutex.unlock();
                            return op_id;
                        };
                        defer self.gpa.free(line_buf);
                        const res = self.service.readMemoryLine(line_buf);
                        const enc_buf = self.gpa.alloc(u8, res.len + 16) catch {
                            self.failOpLocked(op_id, .resource_exhausted);
                            self.mutex.unlock();
                            return op_id;
                        };
                        defer self.gpa.free(enc_buf);
                        const enc = uconi.encodeResult(.{ .read_line = .{
                            .eof = res.eof,
                            .line = line_buf[0..res.len],
                        } }, enc_buf) catch unreachable;
                        self.completeOpLocked(op_id, enc);
                        self.mutex.unlock();
                    },
                    .char_device => {
                        slot.read_max_len = @min(r.max_len, uconi.max_io_len);
                        self.pollPendingCharReadsLocked();
                        self.mutex.unlock();
                    },
                    .stdio => {
                        self.mutex.unlock();
                        if (comptime pal.is_hosted) {
                            if (self.service.host_io) |io| {
                                self.io_group.concurrent(io, stdioReadLineTask, .{ self, op_id, r.max_len }) catch {
                                    self.mutex.lock();
                                    self.failOpLocked(op_id, .resource_exhausted);
                                    self.mutex.unlock();
                                };
                            } else {
                                self.mutex.lock();
                                self.failOpLocked(op_id, .internal_error);
                                self.mutex.unlock();
                            }
                        }
                    },
                }
            },
        }
        return op_id;
    }

    fn stdioReadLineTask(self: *ConsoleSession, op_id: wire.OperationId, max_len: u32) void {
        if (comptime !pal.is_hosted) return;
        const cap = @min(max_len, uconi.max_io_len);
        const line_buf = self.gpa.alloc(u8, cap) catch {
            self.mutex.lock();
            self.failOpLocked(op_id, .resource_exhausted);
            self.mutex.unlock();
            return;
        };
        defer self.gpa.free(line_buf);
        const res = self.service.readStdioLine(line_buf);

        const enc_buf = self.gpa.alloc(u8, res.len + 16) catch {
            self.mutex.lock();
            self.failOpLocked(op_id, .resource_exhausted);
            self.mutex.unlock();
            return;
        };
        defer self.gpa.free(enc_buf);
        const enc = uconi.encodeResult(.{ .read_line = .{
            .eof = res.eof,
            .line = line_buf[0..res.len],
        } }, enc_buf) catch {
            self.mutex.lock();
            self.failOpLocked(op_id, .internal_error);
            self.mutex.unlock();
            return;
        };

        self.mutex.lock();
        self.completeOpLocked(op_id, enc);
        self.mutex.unlock();
    }
};

pub const ConsoleService = struct {
    gpa: std.mem.Allocator,
    kind: BackendKind,
    host_io: if (pal.is_hosted) ?std.Io else void = if (pal.is_hosted) null else {},
    char_dev: ?CharDevice = null,

    mutex: pal.Mutex = .init,
    in_script: []u8 = &.{},
    in_pos: usize = 0,
    out_buf: std.ArrayListUnmanaged(u8) = .empty,

    // Line-editing buffer and ready-line queue for `.char_device`
    cur_line: std.ArrayListUnmanaged(u8) = .empty,
    ready_lines: std.ArrayListUnmanaged([]u8) = .empty,
    char_eof: bool = false,
    last_was_cr: bool = false,

    pub fn initFreestanding(gpa: std.mem.Allocator, backend: Backend) !*ConsoleService {
        const s = try gpa.create(ConsoleService);
        errdefer gpa.destroy(s);
        if (comptime pal.is_hosted) {
            switch (backend) {
                .memory => |script| {
                    const copy = try gpa.dupe(u8, script);
                    s.* = .{ .gpa = gpa, .kind = .memory, .in_script = copy };
                },
                .char_device => |dev| {
                    s.* = .{ .gpa = gpa, .kind = .char_device, .char_dev = dev };
                },
                .stdio => {
                    s.* = .{ .gpa = gpa, .kind = .stdio };
                },
            }
        } else {
            switch (backend) {
                .memory => |script| {
                    const copy = try gpa.dupe(u8, script);
                    s.* = .{ .gpa = gpa, .kind = .memory, .in_script = copy };
                },
                .char_device => |dev| {
                    s.* = .{ .gpa = gpa, .kind = .char_device, .char_dev = dev };
                },
            }
        }
        return s;
    }

    pub fn init(gpa: std.mem.Allocator, io: anytype, backend: Backend) !*ConsoleService {
        const s = try initFreestanding(gpa, backend);
        if (comptime pal.is_hosted) {
            if (@TypeOf(io) == std.Io) {
                s.host_io = io;
            }
        }
        return s;
    }

    pub fn deinit(self: *ConsoleService) void {
        if (self.in_script.len > 0) self.gpa.free(self.in_script);
        self.out_buf.deinit(self.gpa);
        self.cur_line.deinit(self.gpa);
        for (self.ready_lines.items) |line| self.gpa.free(line);
        self.ready_lines.deinit(self.gpa);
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
        self.mutex.lock();
        defer self.mutex.unlock();
        return gpa.dupe(u8, self.out_buf.items);
    }

    /// Drains non-blocking bytes from the `.char_device` (e.g. PL011 UART) into
    /// complete lines. Call this periodically from the bare-metal kernel loop.
    pub fn pollInput(self: *ConsoleService) bool {
        if (self.kind != .char_device) return false;
        const dev = self.char_dev orelse return false;
        var progressed = false;
        while (dev.tryReadByteFn(dev.ctx)) |b| {
            progressed = true;
            self.mutex.lock();
            if (b == 0x04) {
                // Ctrl-D: signal EOF if line is empty, else flush current line
                if (self.cur_line.items.len == 0) {
                    self.char_eof = true;
                } else {
                    const owned = self.cur_line.toOwnedSlice(self.gpa) catch null;
                    if (owned) |line| self.ready_lines.append(self.gpa, line) catch self.gpa.free(line);
                }
                self.mutex.unlock();
                continue;
            }
            if (b == '\n' and self.last_was_cr) {
                self.last_was_cr = false;
                self.mutex.unlock();
                continue;
            }
            self.last_was_cr = (b == '\r');
            if (b == '\r' or b == '\n') {
                if (dev.echo) dev.writeFn(dev.ctx, "\n");
                const owned = self.cur_line.toOwnedSlice(self.gpa) catch null;
                if (owned) |line| {
                    self.ready_lines.append(self.gpa, line) catch self.gpa.free(line);
                }
                self.mutex.unlock();
                continue;
            }
            if (b == 0x08 or b == 0x7f) {
                if (self.cur_line.items.len > 0) {
                    _ = self.cur_line.pop();
                    if (dev.echo) dev.writeFn(dev.ctx, "\x08 \x08");
                }
                self.mutex.unlock();
                continue;
            }
            if (b >= 0x20 and b < 0x7f and self.cur_line.items.len < uconi.max_io_len) {
                self.cur_line.append(self.gpa, b) catch {};
                if (dev.echo) {
                    const ch = [_]u8{b};
                    dev.writeFn(dev.ctx, &ch);
                }
            }
            self.mutex.unlock();
        }
        return progressed;
    }

    const ReadyLine = struct { bytes: []const u8, eof: bool, owned: bool };

    fn popReadyLine(self: *ConsoleService, max_len: u32) ?ReadyLine {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.ready_lines.items.len > 0) {
            const full = self.ready_lines.orderedRemove(0);
            if (full.len <= max_len) {
                return .{ .bytes = full, .eof = false, .owned = true };
            }
            // Truncate to caller's max_len while freeing original buffer via slice copy
            const trimmed = self.gpa.dupe(u8, full[0..max_len]) catch {
                self.gpa.free(full);
                return .{ .bytes = &.{}, .eof = false, .owned = false };
            };
            self.gpa.free(full);
            return .{ .bytes = trimmed, .eof = false, .owned = true };
        }
        if (self.char_eof) {
            return .{ .bytes = &.{}, .eof = true, .owned = false };
        }
        return null;
    }

    fn writeOutput(self: *ConsoleService, data: []const u8) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        switch (self.kind) {
            .memory => {
                self.out_buf.appendSlice(self.gpa, data) catch {};
            },
            .char_device => {
                if (self.char_dev) |dev| dev.writeFn(dev.ctx, data);
            },
            .stdio => {
                if (comptime pal.is_hosted) {
                    if (self.host_io) |io| {
                        var wbuf: [1024]u8 = undefined;
                        var w = std.Io.File.stdout().writer(io, &wbuf);
                        w.interface.writeAll(data) catch {};
                        w.interface.flush() catch {};
                    }
                }
            },
        }
    }

    const LineRes = struct { len: usize, eof: bool };

    fn readMemoryLine(self: *ConsoleService, out: []u8) LineRes {
        self.mutex.lock();
        defer self.mutex.unlock();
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
        if (comptime !pal.is_hosted) return .{ .len = 0, .eof = true };
        const io = self.host_io orelse return .{ .len = 0, .eof = true };
        var rbuf: [1]u8 = undefined;
        var r = std.Io.File.stdin().reader(io, &rbuf);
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
