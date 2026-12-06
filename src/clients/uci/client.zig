//! Layer D — Native Zig UCI v1 client library.
//!
//! Exposes typed operations (`authenticate`, `get`, `set`, `delete`, `list`,
//! `whoami`) over `runtime.client.Connection`.
const std = @import("std");
const Io = std.Io;
const wire = @import("../../protocols/core/wire.zig");
const auth = @import("../../protocols/core/auth.zig");
const uci = @import("../../protocols/uci/v1.zig");
const client_rt = @import("../../runtime/client.zig");
const transport = @import("../../transports/transport.zig");

pub const Client = struct {
    conn: *client_rt.Connection,

    pub const Error = error{
        Unauthenticated,
        PermissionDenied,
        InvalidArgument,
        ResourceExhausted,
        UnsupportedOperation,
        Busy,
        Unavailable,
        UnknownInterface,
        UnknownOperation,
        UnknownEndpoint,
        InternalError,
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
    ) !Client {
        const conn = try client_rt.Connection.connect(gpa, io, endpoint, options);
        return .{ .conn = conn };
    }

    pub fn closeClient(self: *Client) void {
        self.conn.close();
        self.* = undefined;
    }

    pub fn authenticate(self: *Client, token: *const auth.Token, timeout: Io.Timeout) Error!void {
        self.conn.authenticate(token, timeout) catch |err| return switch (err) {
            error.PermissionDenied => error.PermissionDenied,
            error.UnsupportedOperation => error.UnsupportedOperation,
            error.ProtocolError => error.ProtocolError,
            error.OutcomeUnknown => error.OutcomeUnknown,
            error.Disconnected => error.Disconnected,
            error.TooManyOutstanding => error.TooManyOutstanding,
            error.PayloadTooLarge => error.InvalidArgument,
            error.Timeout => error.Timeout,
            error.Canceled => error.Canceled,
            error.UnknownOperation => error.ProtocolError,
        };
    }

    pub fn set(self: *Client, key: []const u8, value: []const u8, timeout: Io.Timeout) Error!void {
        const gpa = self.conn.gpa;
        const buf = gpa.alloc(u8, key.len + value.len + 16) catch return error.ResourceExhausted;
        defer gpa.free(buf);
        const payload = uci.encodeRequest(.{ .set = .{ .key = key, .value = value } }, buf) catch return error.InvalidArgument;
        const id = self.conn.submit(uci.interface_id, uci.version, @intFromEnum(uci.Opcode.set), payload) catch |e| return mapSubmitError(e);
        const comp = try self.waitCompletion(id, timeout);
        defer comp.deinit(gpa);
        _ = uci.decodeResult(.set, comp.payload) catch return error.ProtocolError;
    }

    /// Returns owned value slice (caller frees with `gpa`), or `null` if key does not exist.
    pub fn get(self: *Client, gpa: std.mem.Allocator, key: []const u8, timeout: Io.Timeout) Error!?[]u8 {
        var buf: [uci.max_key_len + 8]u8 = undefined;
        const payload = uci.encodeRequest(.{ .get = .{ .key = key } }, &buf) catch return error.InvalidArgument;
        const id = self.conn.submit(uci.interface_id, uci.version, @intFromEnum(uci.Opcode.get), payload) catch |e| return mapSubmitError(e);
        const comp = try self.waitCompletion(id, timeout);
        defer comp.deinit(self.conn.gpa);
        const res = uci.decodeResult(.get, comp.payload) catch return error.ProtocolError;
        if (!res.get.exists) return null;
        return gpa.dupe(u8, res.get.value) catch return error.ResourceExhausted;
    }

    pub fn delete(self: *Client, key: []const u8, timeout: Io.Timeout) Error!bool {
        var buf: [uci.max_key_len + 8]u8 = undefined;
        const payload = uci.encodeRequest(.{ .delete = .{ .key = key } }, &buf) catch return error.InvalidArgument;
        const id = self.conn.submit(uci.interface_id, uci.version, @intFromEnum(uci.Opcode.delete), payload) catch |e| return mapSubmitError(e);
        const comp = try self.waitCompletion(id, timeout);
        defer comp.deinit(self.conn.gpa);
        const res = uci.decodeResult(.delete, comp.payload) catch return error.ProtocolError;
        return res.delete.existed;
    }

    /// Returns owned list of owned key slices. Caller frees each key and the outer slice.
    pub fn list(self: *Client, gpa: std.mem.Allocator, prefix: []const u8, timeout: Io.Timeout) Error![][]u8 {
        var buf: [uci.max_key_len + 8]u8 = undefined;
        const payload = uci.encodeRequest(.{ .list = .{ .prefix = prefix } }, &buf) catch return error.InvalidArgument;
        const id = self.conn.submit(uci.interface_id, uci.version, @intFromEnum(uci.Opcode.list), payload) catch |e| return mapSubmitError(e);
        const comp = try self.waitCompletion(id, timeout);
        defer comp.deinit(self.conn.gpa);
        const res = uci.decodeResult(.list, comp.payload) catch return error.ProtocolError;

        var keys = gpa.alloc([]u8, res.list.count) catch return error.ResourceExhausted;
        var filled: usize = 0;
        errdefer {
            for (keys[0..filled]) |k| gpa.free(k);
            gpa.free(keys);
        }
        var it = res.list.iterator();
        while (it.next()) |k| {
            keys[filled] = gpa.dupe(u8, k) catch return error.ResourceExhausted;
            filled += 1;
        }
        return keys;
    }

    pub fn whoami(self: *Client, timeout: Io.Timeout) Error!auth.Principal {
        const id = self.conn.submit(uci.interface_id, uci.version, @intFromEnum(uci.Opcode.whoami), &.{}) catch |e| return mapSubmitError(e);
        const comp = try self.waitCompletion(id, timeout);
        defer comp.deinit(self.conn.gpa);
        const res = uci.decodeResult(.whoami, comp.payload) catch return error.ProtocolError;
        const w = res.whoami;
        if (w.subject.len > auth.max_subject_len or w.scope.len > auth.max_scope_len) return error.ProtocolError;
        var p: auth.Principal = .{
            .rights = w.rights,
            .subject_len = @intCast(w.subject.len),
            .scope_len = @intCast(w.scope.len),
        };
        @memcpy(p.subject_buf[0..w.subject.len], w.subject);
        @memcpy(p.scope_buf[0..w.scope.len], w.scope);
        return p;
    }

    fn waitCompletion(self: *Client, id: wire.OperationId, timeout: Io.Timeout) Error!client_rt.Completion {
        const outcome = self.conn.wait(id, timeout) catch |err| return switch (err) {
            error.Timeout => error.Timeout,
            error.Canceled => error.Canceled,
            error.UnknownOperation => error.ProtocolError,
        };
        return switch (outcome) {
            .completed => |c| c,
            .outcome_unknown => error.OutcomeUnknown,
            .failed => |f| mapWireError(f.code),
        };
    }

    fn mapSubmitError(err: client_rt.SubmitError) Error {
        return switch (err) {
            error.Disconnected => error.Disconnected,
            error.TooManyOutstanding => error.TooManyOutstanding,
            error.PayloadTooLarge => error.InvalidArgument,
        };
    }

    fn mapWireError(code: wire.ErrorCode) Error {
        return switch (code) {
            .unauthenticated => error.Unauthenticated,
            .permission_denied => error.PermissionDenied,
            .invalid_argument => error.InvalidArgument,
            .resource_exhausted => error.ResourceExhausted,
            .unsupported_operation => error.UnsupportedOperation,
            .busy => error.Busy,
            .unavailable => error.Unavailable,
            .unknown_interface => error.UnknownInterface,
            .unknown_operation => error.UnknownOperation,
            .unknown_endpoint => error.UnknownEndpoint,
            .internal_error => error.InternalError,
            else => error.ProtocolError,
        };
    }
};
