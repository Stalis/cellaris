//! Layer D — In-memory Key-Value Configuration Service implementing UCI v1.
//!
//! Enforces strict per-session scope & rights authorization using verified
//! `auth.Principal` identities:
//!   * Each application receives a capability token scoped to its own prefix
//!     (e.g. `scope = "app_alpha."`).
//!   * Any `GET`, `SET`, `DELETE`, or `LIST` outside the caller's authorized
//!     scope — or lacking the required right bit — fails with `PermissionDenied`.
//!   * Unauthenticated sessions fail with `Unauthenticated`.
const std = @import("std");
const pal = @import("../../pal/pal.zig");
const wire = @import("../../protocols/core/wire.zig");
const auth = @import("../../protocols/core/auth.zig");
const uci = @import("../../protocols/uci/v1.zig");

pub const interface = uci.interface_id;
pub const interface_version = uci.version;

pub const Options = struct {
    max_keys: usize = 1024,
    max_total_bytes: usize = 4 * 1024 * 1024,
};

pub const SessionState = struct {
    mutex: pal.Mutex = .init,
    principal: ?auth.Principal = null,
};

pub const KvConfig = struct {
    gpa: std.mem.Allocator,
    options: Options,
    rwlock: pal.RwLock = .init,
    entries: std.StringHashMapUnmanaged([]u8) = .empty,
    total_bytes: usize = 0,

    pub const interface = uci.interface_id;
    pub const interface_version = uci.version;
    pub const Session = SessionState;

    pub fn initFreestanding(gpa: std.mem.Allocator, options: Options) KvConfig {
        return .{ .gpa = gpa, .options = options };
    }

    /// Hosted-compatible constructor (ignores unused `io` parameter).
    pub fn init(gpa: std.mem.Allocator, _: anytype, options: Options) KvConfig {
        return initFreestanding(gpa, options);
    }

    pub fn deinit(self: *KvConfig) void {
        var it = self.entries.iterator();
        while (it.next()) |kv| {
            self.gpa.free(kv.key_ptr.*);
            self.gpa.free(kv.value_ptr.*);
        }
        self.entries.deinit(self.gpa);
        self.* = undefined;
    }

    pub fn initSession(self: *KvConfig, session: *Session) void {
        _ = self;
        session.* = .{};
    }

    pub fn deinitSession(self: *KvConfig, session: *Session) void {
        _ = self;
        session.* = undefined;
    }

    /// Runtime hook called by `server_rt.Server` (or local host) once a token is verified.
    pub fn onAuthenticated(self: *KvConfig, session: *Session, principal: auth.Principal) void {
        _ = self;
        session.mutex.lock();
        defer session.mutex.unlock();
        session.principal = principal;
    }

    /// Service runtime handler entry point.
    pub fn handle(
        self: *KvConfig,
        session: *Session,
        opcode: u16,
        payload: []const u8,
        out: []u8,
    ) wire.DispatchResult {
        return uci.dispatch(self, session, opcode, payload, out);
    }

    /// Administrative helper to seed values directly in host code/tests.
    pub fn seed(self: *KvConfig, key: []const u8, value: []const u8) uci.ImplError!void {
        if (!uci.validKey(key) or value.len > uci.max_value_len) return error.InvalidArgument;
        self.rwlock.lock();
        defer self.rwlock.unlock();
        try self.putLocked(key, value);
    }

    fn requirePrincipal(self: *KvConfig, session: *Session) uci.ImplError!auth.Principal {
        _ = self;
        session.mutex.lock();
        defer session.mutex.unlock();
        return session.principal orelse error.Unauthenticated;
    }

    pub const GetResult = struct { exists: bool, len: usize };

    pub fn get(self: *KvConfig, session: *Session, key: []const u8, out: []u8) uci.ImplError!GetResult {
        const p = try self.requirePrincipal(session);
        if (!p.allowsKey(key, .read)) return error.PermissionDenied;

        self.rwlock.lockShared();
        defer self.rwlock.unlockShared();

        const val = self.entries.get(key) orelse return .{ .exists = false, .len = 0 };
        if (val.len > out.len) return error.ResourceExhausted;
        @memcpy(out[0..val.len], val);
        return .{ .exists = true, .len = val.len };
    }

    pub fn set(self: *KvConfig, session: *Session, key: []const u8, value: []const u8) uci.ImplError!void {
        const p = try self.requirePrincipal(session);
        if (!p.allowsKey(key, .write)) return error.PermissionDenied;

        self.rwlock.lock();
        defer self.rwlock.unlock();
        try self.putLocked(key, value);
    }

    pub fn delete(self: *KvConfig, session: *Session, key: []const u8) uci.ImplError!bool {
        const p = try self.requirePrincipal(session);
        if (!p.allowsKey(key, .delete)) return error.PermissionDenied;

        self.rwlock.lock();
        defer self.rwlock.unlock();

        if (self.entries.fetchRemove(key)) |kv| {
            self.total_bytes -= kv.key.len + kv.value.len;
            self.gpa.free(kv.key);
            self.gpa.free(kv.value);
            return true;
        }
        return false;
    }

    pub fn listEncoded(self: *KvConfig, session: *Session, prefix: []const u8, out: []u8) uci.ImplError![]u8 {
        const p = try self.requirePrincipal(session);
        if (!p.allowsPrefix(prefix, .list)) return error.PermissionDenied;

        self.rwlock.lockShared();
        defer self.rwlock.unlockShared();

        var matched: [uci.max_list_keys][]const u8 = undefined;
        var count: usize = 0;

        var it = self.entries.keyIterator();
        while (it.next()) |kptr| {
            const k = kptr.*;
            if (std.mem.startsWith(u8, k, prefix)) {
                if (count >= uci.max_list_keys) return error.ResourceExhausted;
                matched[count] = k;
                count += 1;
            }
        }

        // Deterministic lexicographical ordering
        std.mem.sort([]const u8, matched[0..count], {}, lessThanStr);
        return uci.encodeListResult(matched[0..count], out) catch return error.ResourceExhausted;
    }

    pub fn whoami(self: *KvConfig, session: *Session) uci.ImplError!auth.Principal {
        return self.requirePrincipal(session);
    }

    fn putLocked(self: *KvConfig, key: []const u8, value: []const u8) uci.ImplError!void {
        if (self.entries.getPtr(key)) |existing_val_ptr| {
            const old_len = existing_val_ptr.*.len;
            const new_total = self.total_bytes - old_len + value.len;
            if (new_total > self.options.max_total_bytes) return error.ResourceExhausted;
            const val_copy = self.gpa.dupe(u8, value) catch return error.ResourceExhausted;
            self.gpa.free(existing_val_ptr.*);
            existing_val_ptr.* = val_copy;
            self.total_bytes = new_total;
            return;
        }

        if (self.entries.count() >= self.options.max_keys) return error.ResourceExhausted;
        const delta = key.len + value.len;
        if (self.total_bytes + delta > self.options.max_total_bytes) return error.ResourceExhausted;

        const key_copy = self.gpa.dupe(u8, key) catch return error.ResourceExhausted;
        errdefer self.gpa.free(key_copy);
        const val_copy = self.gpa.dupe(u8, value) catch return error.ResourceExhausted;
        errdefer self.gpa.free(val_copy);

        self.entries.put(self.gpa, key_copy, val_copy) catch return error.ResourceExhausted;
        self.total_bytes += delta;
    }

    fn lessThanStr(_: void, a: []const u8, b: []const u8) bool {
        return std.mem.order(u8, a, b) == .lt;
    }
};
