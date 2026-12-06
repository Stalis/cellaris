//! Layer D — UFSI v1 client library.
//!
//! Exposes typed, ergonomic operations on top of `runtime.client.Connection`.
//!
//! Two levels of API:
//! 1. Asynchronous primitives: `openAsync`, `readAsync`, `writeAsync`,
//!    `closeAsync`, `statAsync` returning correlation `OperationId`s.
//! 2. Synchronous-style helpers: `open`, `read`, `write`, `close`, `stat`
//!    which submit, wait, and decode.
//! 3. Streaming helper: `ReadStream` maintaining bounded in-flight reads.
//! 4. Whole-file helper: `readFile` asynchronously reading up to a bound.
const std = @import("std");
const Io = std.Io;
const wire = @import("../../protocols/core/wire.zig");
const client_rt = @import("../../runtime/client.zig");
const transport = @import("../../transports/transport.zig");
const ufsi = @import("../../protocols/ufsi/v1.zig");

pub const Client = struct {
    conn: *client_rt.Connection,

    pub const ConnectError = anyerror;
    pub const Error = error{
        NotFound,
        PermissionDenied,
        InvalidHandle,
        InvalidOffset,
        UnsupportedOperation,
        ResourceExhausted,
        InternalError,
        InvalidArgument,
        Busy,
        Unavailable,
        UnknownInterface,
        UnknownOperation,
        UnknownEndpoint,
        ProtocolError,
        OutcomeUnknown,
        Disconnected,
        TooManyOutstanding,
        Timeout,
        Canceled,
    };

    pub fn connect(
        gpa: std.mem.Allocator,
        io: Io,
        endpoint: transport.Endpoint,
        options: client_rt.Options,
    ) ConnectError!Client {
        const conn = try client_rt.Connection.connect(gpa, io, endpoint, options);
        return .{ .conn = conn };
    }

    pub fn closeClient(self: *Client) void {
        self.conn.close();
        self.* = undefined;
    }

    pub fn openAsync(
        self: *Client,
        path: []const u8,
        mode: ufsi.AccessMode,
        flags: ufsi.OpenFlags,
    ) client_rt.SubmitError!wire.OperationId {
        var buf: [ufsi.max_path_len + 8]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .open = .{ .path = path, .mode = mode, .flags = flags } }, &buf) catch unreachable;
        return self.conn.submit(ufsi.interface_id, ufsi.version, @intFromEnum(ufsi.Opcode.open), payload);
    }

    pub fn readAsync(
        self: *Client,
        handle: ufsi.FileHandle,
        offset: u64,
        length: u32,
    ) client_rt.SubmitError!wire.OperationId {
        std.debug.assert(length <= ufsi.max_io_len);
        var buf: [32]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .read = .{ .handle = handle, .offset = offset, .length = length } }, &buf) catch unreachable;
        return self.conn.submit(ufsi.interface_id, ufsi.version, @intFromEnum(ufsi.Opcode.read), payload);
    }

    pub fn writeAsync(
        self: *Client,
        handle: ufsi.FileHandle,
        offset: u64,
        data: []const u8,
    ) client_rt.SubmitError!wire.OperationId {
        std.debug.assert(data.len <= ufsi.max_io_len);
        const gpa = self.conn.gpa;
        const buf = gpa.alloc(u8, data.len + 32) catch return error.TooManyOutstanding;
        defer gpa.free(buf);
        const payload = ufsi.encodeRequest(.{ .write = .{ .handle = handle, .offset = offset, .data = data } }, buf) catch unreachable;
        return self.conn.submit(ufsi.interface_id, ufsi.version, @intFromEnum(ufsi.Opcode.write), payload);
    }

    pub fn closeAsync(self: *Client, handle: ufsi.FileHandle) client_rt.SubmitError!wire.OperationId {
        var buf: [16]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .close = .{ .handle = handle } }, &buf) catch unreachable;
        return self.conn.submit(ufsi.interface_id, ufsi.version, @intFromEnum(ufsi.Opcode.close), payload);
    }

    pub fn statAsync(self: *Client, path: []const u8) client_rt.SubmitError!wire.OperationId {
        var buf: [ufsi.max_path_len + 8]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .stat = .{ .path = path } }, &buf) catch unreachable;
        return self.conn.submit(ufsi.interface_id, ufsi.version, @intFromEnum(ufsi.Opcode.stat), payload);
    }

    pub fn waitResult(self: *Client, op: ufsi.Opcode, id: wire.OperationId, timeout: Io.Timeout) Error!ufsi.Result {
        const outcome = self.conn.wait(id, timeout) catch |err| return switch (err) {
            error.Timeout => error.Timeout,
            error.Canceled => error.Canceled,
            error.UnknownOperation => error.ProtocolError,
        };
        switch (outcome) {
            .outcome_unknown => return error.OutcomeUnknown,
            .failed => |f| return mapWireError(f.code),
            .completed => |c| {
                defer c.deinit(self.conn.gpa);
                return ufsi.decodeResult(op, c.payload) catch error.ProtocolError;
            },
        }
    }

    pub fn open(
        self: *Client,
        path: []const u8,
        mode: ufsi.AccessMode,
        flags: ufsi.OpenFlags,
        timeout: Io.Timeout,
    ) Error!ufsi.FileHandle {
        const id = self.openAsync(path, mode, flags) catch |e| return mapSubmitError(e);
        const res = try self.waitResult(.open, id, timeout);
        return res.open;
    }

    pub fn readChunk(
        self: *Client,
        handle: ufsi.FileHandle,
        offset: u64,
        out: []u8,
        timeout: Io.Timeout,
    ) Error!struct { len: usize, eof: bool } {
        const to_read: u32 = @intCast(@min(out.len, ufsi.max_io_len));
        const id = self.readAsync(handle, offset, to_read) catch |e| return mapSubmitError(e);
        const outcome = self.conn.wait(id, timeout) catch |err| return switch (err) {
            error.Timeout => error.Timeout,
            error.Canceled => error.Canceled,
            error.UnknownOperation => error.ProtocolError,
        };
        switch (outcome) {
            .outcome_unknown => return error.OutcomeUnknown,
            .failed => |f| return mapWireError(f.code),
            .completed => |c| {
                defer c.deinit(self.conn.gpa);
                const res = ufsi.decodeResult(.read, c.payload) catch return error.ProtocolError;
                const n = res.read.data.len;
                @memcpy(out[0..n], res.read.data);
                return .{ .len = n, .eof = res.read.eof };
            },
        }
    }

    pub fn writeChunk(
        self: *Client,
        handle: ufsi.FileHandle,
        offset: u64,
        data: []const u8,
        timeout: Io.Timeout,
    ) Error!u32 {
        const to_write = data[0..@min(data.len, ufsi.max_io_len)];
        const id = self.writeAsync(handle, offset, to_write) catch |e| return mapSubmitError(e);
        const res = try self.waitResult(.write, id, timeout);
        return res.write;
    }

    pub fn closeHandle(self: *Client, handle: ufsi.FileHandle, timeout: Io.Timeout) Error!void {
        const id = self.closeAsync(handle) catch |e| return mapSubmitError(e);
        _ = try self.waitResult(.close, id, timeout);
    }

    pub fn stat(self: *Client, path: []const u8, timeout: Io.Timeout) Error!ufsi.Stat {
        const id = self.statAsync(path) catch |e| return mapSubmitError(e);
        const res = try self.waitResult(.stat, id, timeout);
        return res.stat;
    }

    pub const OwnedDirEntry = struct {
        kind: ufsi.FileKind,
        size: u64,
        path: []u8,
    };

    /// Lists entries matching `prefix` (empty `""` or `"/"` lists all).
    /// Caller owns each `entry.path` and the returned slice.
    pub fn list(self: *Client, gpa: std.mem.Allocator, prefix: []const u8, timeout: Io.Timeout) Error![]OwnedDirEntry {
        var req_buf: [ufsi.max_path_len + 8]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .list = .{ .prefix = prefix } }, &req_buf) catch return error.InvalidArgument;
        const id = self.conn.submit(ufsi.interface_id, ufsi.version, @intFromEnum(ufsi.Opcode.list), payload) catch |e| return mapSubmitError(e);
        const outcome = self.conn.wait(id, timeout) catch |err| return switch (err) {
            error.Timeout => error.Timeout,
            error.Canceled => error.Canceled,
            error.UnknownOperation => error.ProtocolError,
        };
        switch (outcome) {
            .outcome_unknown => return error.OutcomeUnknown,
            .failed => |f| return mapWireError(f.code),
            .completed => |c| {
                defer c.deinit(self.conn.gpa);
                const res = ufsi.decodeResult(.list, c.payload) catch return error.ProtocolError;
                const entries = gpa.alloc(OwnedDirEntry, res.list.count) catch return error.ResourceExhausted;
                var filled: usize = 0;
                errdefer {
                    for (entries[0..filled]) |e| gpa.free(e.path);
                    gpa.free(entries);
                }
                var it = res.list.iterator();
                while (it.next()) |ent| {
                    entries[filled] = .{
                        .kind = ent.kind,
                        .size = ent.size,
                        .path = gpa.dupe(u8, ent.path) catch return error.ResourceExhausted,
                    };
                    filled += 1;
                }
                return entries;
            },
        }
    }

    pub fn remove(self: *Client, path: []const u8, timeout: Io.Timeout) Error!void {
        var req_buf: [ufsi.max_path_len + 8]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .remove = .{ .path = path } }, &req_buf) catch return error.InvalidArgument;
        const id = self.conn.submit(ufsi.interface_id, ufsi.version, @intFromEnum(ufsi.Opcode.remove), payload) catch |e| return mapSubmitError(e);
        _ = try self.waitResult(.remove, id, timeout);
    }

    pub fn rename(self: *Client, old_path: []const u8, new_path: []const u8, timeout: Io.Timeout) Error!void {
        var req_buf: [ufsi.max_path_len * 2 + 16]u8 = undefined;
        const payload = ufsi.encodeRequest(.{ .rename = .{ .old_path = old_path, .new_path = new_path } }, &req_buf) catch return error.InvalidArgument;
        const id = self.conn.submit(ufsi.interface_id, ufsi.version, @intFromEnum(ufsi.Opcode.rename), payload) catch |e| return mapSubmitError(e);
        _ = try self.waitResult(.rename, id, timeout);
    }

    /// Application helper: reads an entire file into memory asynchronously.
    /// Internal chunks are pipelined up to `read_ahead` deep. Bounded by
    /// `max_bytes` to avoid unbounded allocations on untrusted files.
    pub fn readFile(
        self: *Client,
        gpa: std.mem.Allocator,
        path: []const u8,
        max_bytes: usize,
        timeout: Io.Timeout,
    ) Error![]u8 {
        const handle = try self.open(path, .read, .{}, timeout);
        defer self.closeHandle(handle, timeout) catch {};

        var stream = try self.reader(handle, .{ .chunk_size = 16 * 1024, .read_ahead = 4 });
        defer stream.deinit();

        var out: std.ArrayListUnmanaged(u8) = .empty;
        errdefer out.deinit(gpa);

        var chunk_buf: [16 * 1024]u8 = undefined;
        while (try stream.next(&chunk_buf, timeout)) |chunk| {
            if (out.items.len + chunk.len > max_bytes) return error.ResourceExhausted;
            out.appendSlice(gpa, chunk) catch return error.ResourceExhausted;
        }
        return out.toOwnedSlice(gpa) catch error.ResourceExhausted;
    }

    pub const StreamOptions = struct {
        chunk_size: u32 = 16 * 1024,
        /// Maximum concurrent in-flight read operations.
        read_ahead: u8 = 4,
    };

    /// Bounded-window read-ahead stream.
    pub fn reader(self: *Client, handle: ufsi.FileHandle, opts: StreamOptions) Error!ReadStream {
        std.debug.assert(opts.chunk_size <= ufsi.max_io_len);
        std.debug.assert(opts.read_ahead > 0 and opts.read_ahead <= 16);
        var s: ReadStream = .{
            .client = self,
            .handle = handle,
            .chunk_size = opts.chunk_size,
            .window_cap = opts.read_ahead,
        };
        try s.fillWindow();
        return s;
    }

    pub const ReadStream = struct {
        client: *Client,
        handle: ufsi.FileHandle,
        chunk_size: u32,
        window_cap: u8,
        next_offset: u64 = 0,
        eof_seen: bool = false,

        ring: [16]wire.OperationId = undefined,
        head: u8 = 0,
        count: u8 = 0,

        pub fn deinit(s: *ReadStream) void {
            while (s.count > 0) {
                const id = s.ring[s.head];
                s.client.conn.abandon(id);
                s.head = (s.head + 1) % 16;
                s.count -= 1;
            }
        }

        pub fn next(s: *ReadStream, out: []u8, timeout: Io.Timeout) Error!?[]const u8 {
            if (s.count == 0) return null;
            const id = s.ring[s.head];
            s.head = (s.head + 1) % 16;
            s.count -= 1;

            const outcome = s.client.conn.wait(id, timeout) catch |err| return switch (err) {
                error.Timeout => error.Timeout,
                error.Canceled => error.Canceled,
                error.UnknownOperation => error.ProtocolError,
            };
            switch (outcome) {
                .outcome_unknown => return error.OutcomeUnknown,
                .failed => |f| return mapWireError(f.code),
                .completed => |c| {
                    defer c.deinit(s.client.conn.gpa);
                    const res = ufsi.decodeResult(.read, c.payload) catch return error.ProtocolError;
                    if (res.read.eof) s.eof_seen = true;
                    if (res.read.data.len == 0) {
                        s.deinit();
                        return null;
                    }
                    const n = res.read.data.len;
                    @memcpy(out[0..n], res.read.data);
                    try s.fillWindow();
                    return out[0..n];
                },
            }
        }

        fn fillWindow(s: *ReadStream) Error!void {
            while (!s.eof_seen and s.count < s.window_cap) {
                const id = s.client.readAsync(s.handle, s.next_offset, s.chunk_size) catch |e| return mapSubmitError(e);
                const tail = (s.head + s.count) % 16;
                s.ring[tail] = id;
                s.count += 1;
                s.next_offset += s.chunk_size;
            }
        }
    };

    fn mapSubmitError(err: client_rt.SubmitError) Error {
        return switch (err) {
            error.Disconnected => error.Disconnected,
            error.TooManyOutstanding => error.TooManyOutstanding,
            error.PayloadTooLarge => error.InvalidArgument,
        };
    }

    fn mapWireError(code: wire.ErrorCode) Error {
        return switch (code) {
            .not_found => error.NotFound,
            .permission_denied => error.PermissionDenied,
            .invalid_handle => error.InvalidHandle,
            .invalid_offset => error.InvalidOffset,
            .unsupported_operation => error.UnsupportedOperation,
            .resource_exhausted => error.ResourceExhausted,
            .internal_error => error.InternalError,
            .invalid_argument => error.InvalidArgument,
            .busy => error.Busy,
            .unavailable => error.Unavailable,
            .unknown_interface => error.UnknownInterface,
            .unknown_operation => error.UnknownOperation,
            .unknown_endpoint => error.UnknownEndpoint,
            else => error.ProtocolError,
        };
    }
};
