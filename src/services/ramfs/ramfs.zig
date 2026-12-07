//! Layer D — In-memory filesystem service implementing UFSI v1.
//!
//! Concurrency & safety:
//! * Freestanding-safe synchronization via `pal.Mutex` / `pal.RwLock`.
//! * Per-session handle tables with generation counters preventing stale handle
//!   reuse and cross-session handle forgery.
//! * Reference-counted `File` objects so `REMOVE` while open stays memory-safe
//!   (open handles continue reading/writing until closed; storage is freed when
//!   the last reference drops).
//! * Optional per-session `auth.Principal` capability enforcement (rights + path
//!   prefix scope) used by the Cellaris Kernel Service Manager.
const std = @import("std");
const pal = @import("../../pal/pal.zig");
const wire = @import("../../protocols/core/wire.zig");
const auth = @import("../../protocols/core/auth.zig");
const ufsi = @import("../../protocols/ufsi/v1.zig");

pub const interface = ufsi.interface_id;
pub const interface_version = ufsi.version;

pub const Options = struct {
    max_files: usize = 1024,
    max_file_size: usize = 16 * 1024 * 1024,
    max_total_bytes: usize = 64 * 1024 * 1024,
    max_open_per_session: u16 = 64,
};

pub const File = struct {
    rwlock: pal.RwLock = .init,
    refcount: std.atomic.Value(u32) = .init(1),
    path: []u8,
    data: std.ArrayListUnmanaged(u8) = .empty,
};

const HandleSlot = struct {
    generation: u48 = 1,
    file: ?*File = null,
    mode: ufsi.AccessMode = .read,
};

pub const SessionState = struct {
    mutex: pal.Mutex = .init,
    slots: []HandleSlot = &.{},
    principal: ?auth.Principal = null,
};

pub const RamFs = struct {
    gpa: std.mem.Allocator,
    options: Options,
    namespace_mutex: pal.Mutex = .init,
    files: std.StringHashMapUnmanaged(*File) = .empty,
    total_bytes: std.atomic.Value(usize) = .init(0),

    pub const interface = ufsi.interface_id;
    pub const interface_version = ufsi.version;
    pub const Session = SessionState;

    pub fn initFreestanding(gpa: std.mem.Allocator, options: Options) RamFs {
        return .{ .gpa = gpa, .options = options };
    }

    /// Hosted-compatible constructor (ignores unused `io` parameter).
    pub fn init(gpa: std.mem.Allocator, _: anytype, options: Options) RamFs {
        return initFreestanding(gpa, options);
    }

    pub fn deinit(fs: *RamFs) void {
        var it = fs.files.valueIterator();
        while (it.next()) |f| {
            fs.releaseFile(f.*);
        }
        fs.files.deinit(fs.gpa);
        fs.* = undefined;
    }

    pub fn initSession(fs: *RamFs, session: *Session) void {
        const slots = fs.gpa.alloc(HandleSlot, fs.options.max_open_per_session) catch @panic("oom in initSession");
        @memset(slots, .{});
        session.* = .{ .slots = slots, .principal = null };
    }

    pub fn deinitSession(fs: *RamFs, session: *Session) void {
        for (session.slots) |*s| {
            if (s.file) |f| {
                fs.releaseFile(f);
                s.file = null;
            }
        }
        fs.gpa.free(session.slots);
        session.* = undefined;
    }

    pub fn onAuthenticated(_: *RamFs, session: *Session, principal: auth.Principal) void {
        session.mutex.lock();
        defer session.mutex.unlock();
        session.principal = principal;
    }

    fn getPrincipal(session: *Session) ?auth.Principal {
        session.mutex.lock();
        defer session.mutex.unlock();
        return session.principal;
    }

    fn checkPathAccess(session: *Session, path: []const u8, right: auth.RightKind) ufsi.ImplError!void {
        const p = getPrincipal(session) orelse return;
        if (!p.allowsKey(path, right)) return error.PermissionDenied;
    }

    fn checkPrefixAccess(session: *Session, prefix: []const u8) ufsi.ImplError!void {
        const p = getPrincipal(session) orelse return;
        if (!p.hasRight(.list)) return error.PermissionDenied;
        const sc = p.scope();
        if (std.mem.eql(u8, sc, "*")) return;
        if (prefix.len == 0 or std.mem.eql(u8, prefix, "/")) return; // filtered in listEncodedSession
        if (!std.mem.startsWith(u8, prefix, sc) and !std.mem.startsWith(u8, sc, prefix)) {
            return error.PermissionDenied;
        }
    }

    fn releaseFile(fs: *RamFs, f: *File) void {
        if (f.refcount.fetchSub(1, .release) == 1) {
            _ = f.refcount.load(.acquire);
            _ = fs.total_bytes.fetchSub(f.data.items.len, .monotonic);
            f.data.deinit(fs.gpa);
            fs.gpa.free(f.path);
            fs.gpa.destroy(f);
        }
    }

    /// Service runtime handler entry point.
    pub fn handle(
        fs: *RamFs,
        session: *Session,
        opcode: u16,
        payload: []const u8,
        out: []u8,
    ) wire.DispatchResult {
        return ufsi.dispatch(fs, session, opcode, payload, out);
    }

    pub fn open(
        fs: *RamFs,
        session: *Session,
        path: []const u8,
        mode: ufsi.AccessMode,
        flags: ufsi.OpenFlags,
    ) ufsi.ImplError!ufsi.FileHandle {
        if (mode.canRead()) try checkPathAccess(session, path, .read);
        if (flags.truncate) {
            try checkPathAccess(session, path, .write);
        } else if (mode.canWrite() or flags.create) {
            // Allow either full `write` or `append`-only capability on open.
            if (getPrincipal(session)) |p| {
                if (!p.allowsKey(path, .write) and !p.allowsKey(path, .append)) {
                    return error.PermissionDenied;
                }
            }
        }

        fs.namespace_mutex.lock();
        defer fs.namespace_mutex.unlock();

        var file = fs.files.get(path);
        if (file == null) {
            if (!flags.create) return error.NotFound;
            if (fs.files.count() >= fs.options.max_files) return error.ResourceExhausted;

            const new_file = fs.gpa.create(File) catch return error.ResourceExhausted;
            errdefer fs.gpa.destroy(new_file);
            const path_copy = fs.gpa.dupe(u8, path) catch return error.ResourceExhausted;
            errdefer fs.gpa.free(path_copy);

            new_file.* = .{ .path = path_copy };
            fs.files.put(fs.gpa, path_copy, new_file) catch {
                fs.gpa.free(path_copy);
                fs.gpa.destroy(new_file);
                return error.ResourceExhausted;
            };
            file = new_file;
        }

        const f = file.?;
        if (flags.truncate and mode.canWrite()) {
            f.rwlock.lock();
            defer f.rwlock.unlock();
            _ = fs.total_bytes.fetchSub(f.data.items.len, .monotonic);
            f.data.shrinkRetainingCapacity(0);
        }

        session.mutex.lock();
        defer session.mutex.unlock();
        const idx = for (session.slots, 0..) |s, i| {
            if (s.file == null) break i;
        } else return error.ResourceExhausted;

        _ = f.refcount.fetchAdd(1, .monotonic);
        const slot = &session.slots[idx];
        slot.file = f;
        slot.mode = mode;
        const raw_handle: u64 = (@as(u64, slot.generation) << 16) | @as(u64, @intCast(idx + 1));
        return @enumFromInt(raw_handle);
    }

    pub const ReadResult = struct { len: usize, eof: bool };

    pub fn read(
        fs: *RamFs,
        session: *Session,
        handle_val: ufsi.FileHandle,
        offset: u64,
        out: []u8,
    ) ufsi.ImplError!ReadResult {
        session.mutex.lock();
        const slot = fs.lookupSlot(session, handle_val) orelse {
            session.mutex.unlock();
            return error.InvalidHandle;
        };
        if (!slot.mode.canRead()) {
            session.mutex.unlock();
            return error.PermissionDenied;
        }
        const file = slot.file.?;
        _ = file.refcount.fetchAdd(1, .monotonic);
        session.mutex.unlock();
        defer fs.releaseFile(file);

        file.rwlock.lockShared();
        defer file.rwlock.unlockShared();

        const data = file.data.items;
        if (offset >= data.len) return .{ .len = 0, .eof = true };
        const available = data.len - offset;
        const to_copy = @min(out.len, available);
        @memcpy(out[0..to_copy], data[offset..][0..to_copy]);
        const eof = (offset + to_copy) >= data.len;
        return .{ .len = to_copy, .eof = eof };
    }

    pub fn write(
        fs: *RamFs,
        session: *Session,
        handle_val: ufsi.FileHandle,
        offset: u64,
        data: []const u8,
    ) ufsi.ImplError!u32 {
        session.mutex.lock();
        const slot = fs.lookupSlot(session, handle_val) orelse {
            session.mutex.unlock();
            return error.InvalidHandle;
        };
        if (!slot.mode.canWrite()) {
            session.mutex.unlock();
            return error.PermissionDenied;
        }
        const file = slot.file.?;
        _ = file.refcount.fetchAdd(1, .monotonic);
        session.mutex.unlock();
        defer fs.releaseFile(file);

        file.rwlock.lock();
        defer file.rwlock.unlock();

        // Enforce append-only capability: callers holding `append` without `write`
        // may ONLY write at current EOF (`offset == file.data.items.len`).
        if (getPrincipal(session)) |p| {
            if (!p.hasRight(.write) and p.hasRight(.append)) {
                if (offset != file.data.items.len) return error.PermissionDenied;
            }
        }

        // No sparse holes.
        if (offset > file.data.items.len) return error.InvalidOffset;
        const new_end = offset + data.len;
        if (new_end > fs.options.max_file_size) return error.ResourceExhausted;
        const growth: usize = if (new_end > file.data.items.len) new_end - file.data.items.len else 0;
        if (growth > 0) {
            const prev_total = fs.total_bytes.fetchAdd(growth, .monotonic);
            if (prev_total + growth > fs.options.max_total_bytes) {
                _ = fs.total_bytes.fetchSub(growth, .monotonic);
                return error.ResourceExhausted;
            }
            file.data.resize(fs.gpa, new_end) catch {
                _ = fs.total_bytes.fetchSub(growth, .monotonic);
                return error.ResourceExhausted;
            };
        }
        @memcpy(file.data.items[offset..][0..data.len], data);
        return @intCast(data.len);
    }

    pub fn close(fs: *RamFs, session: *Session, handle_val: ufsi.FileHandle) ufsi.ImplError!void {
        session.mutex.lock();
        const slot = fs.lookupSlot(session, handle_val) orelse {
            session.mutex.unlock();
            return error.InvalidHandle;
        };
        const file = slot.file.?;
        slot.file = null;
        slot.generation +%= 1;
        session.mutex.unlock();
        fs.releaseFile(file);
    }

    fn lookupSlot(fs: *const RamFs, session: *Session, handle_val: ufsi.FileHandle) ?*HandleSlot {
        _ = fs;
        const raw = @intFromEnum(handle_val);
        if (raw == 0) return null;
        const index_1based: u16 = @intCast(raw & 0xffff);
        if (index_1based == 0 or index_1based > session.slots.len) return null;
        const slot = &session.slots[index_1based - 1];
        if (slot.file == null) return null;
        const gen: u48 = @intCast(raw >> 16);
        if (slot.generation != gen) return null;
        return slot;
    }

    /// Direct kernel/test stat helper (no principal check).
    pub fn stat(fs: *RamFs, path: []const u8) ufsi.Stat {
        fs.namespace_mutex.lock();
        defer fs.namespace_mutex.unlock();
        const f = fs.files.get(path) orelse return .{ .exists = false, .kind = .none, .size = 0 };
        f.rwlock.lockShared();
        defer f.rwlock.unlockShared();
        return .{ .exists = true, .kind = .regular, .size = f.data.items.len };
    }

    pub fn statSession(fs: *RamFs, session: *Session, path: []const u8) ufsi.ImplError!ufsi.Stat {
        if (getPrincipal(session)) |p| {
            if (!p.allowsKey(path, .list) and !p.allowsKey(path, .read)) {
                return error.PermissionDenied;
            }
        }
        return fs.stat(path);
    }

    pub fn listEncodedSession(fs: *RamFs, session: *Session, prefix: []const u8, out: []u8) ufsi.ImplError![]u8 {
        try checkPrefixAccess(session, prefix);
        const p = getPrincipal(session);
        const scope_filter: ?[]const u8 = if (p) |*pr| blk: {
            const sc = pr.scope();
            break :blk if (std.mem.eql(u8, sc, "*")) null else sc;
        } else null;
        return fs.listEncodedFiltered(prefix, scope_filter, out);
    }

    pub fn listEncoded(fs: *RamFs, prefix: []const u8, out: []u8) ufsi.ImplError![]u8 {
        return fs.listEncodedFiltered(prefix, null, out);
    }

    fn listEncodedFiltered(fs: *RamFs, prefix: []const u8, scope_filter: ?[]const u8, out: []u8) ufsi.ImplError![]u8 {
        fs.namespace_mutex.lock();
        defer fs.namespace_mutex.unlock();

        var entries: [ufsi.max_list_entries]ufsi.DirEntry = undefined;
        var count: usize = 0;

        var it = fs.files.iterator();
        while (it.next()) |kv| {
            const path = kv.key_ptr.*;
            if (scope_filter) |sc| {
                if (!std.mem.startsWith(u8, path, sc)) continue;
            }
            if (prefix.len == 0 or std.mem.startsWith(u8, path, prefix)) {
                if (count >= ufsi.max_list_entries) return error.ResourceExhausted;
                const f = kv.value_ptr.*;
                f.rwlock.lockShared();
                const size = f.data.items.len;
                f.rwlock.unlockShared();
                entries[count] = .{ .kind = .regular, .size = size, .path = path };
                count += 1;
            }
        }

        std.mem.sort(ufsi.DirEntry, entries[0..count], {}, lessThanEntry);

        var e: wire.Encoder = .{ .buf = out };
        e.int(u16, @intCast(count)) catch return error.ResourceExhausted;
        for (entries[0..count]) |ent| {
            ufsi.encodeDirEntry(&e, ent) catch return error.ResourceExhausted;
        }
        return e.written();
    }

    pub fn removeSession(fs: *RamFs, session: *Session, path: []const u8) ufsi.ImplError!void {
        if (getPrincipal(session)) |p| {
            if (!p.allowsKey(path, .delete)) {
                return error.PermissionDenied;
            }
        }
        return fs.remove(path);
    }

    pub fn remove(fs: *RamFs, path: []const u8) ufsi.ImplError!void {
        fs.namespace_mutex.lock();
        const removed = fs.files.fetchRemove(path);
        fs.namespace_mutex.unlock();
        if (removed) |kv| {
            fs.releaseFile(kv.value);
            return;
        }
        return error.NotFound;
    }

    pub fn renameSession(fs: *RamFs, session: *Session, old_path: []const u8, new_path: []const u8) ufsi.ImplError!void {
        try checkPathAccess(session, old_path, .write);
        try checkPathAccess(session, new_path, .write);
        return fs.rename(old_path, new_path);
    }

    pub fn rename(fs: *RamFs, old_path: []const u8, new_path: []const u8) ufsi.ImplError!void {
        fs.namespace_mutex.lock();
        defer fs.namespace_mutex.unlock();

        const old_file = fs.files.get(old_path) orelse return error.NotFound;
        if (std.mem.eql(u8, old_path, new_path)) return;

        const new_path_copy = fs.gpa.dupe(u8, new_path) catch return error.ResourceExhausted;
        errdefer fs.gpa.free(new_path_copy);

        // Ensure map has capacity before removing old key so failure cannot lose old_file.
        fs.files.ensureUnusedCapacity(fs.gpa, 1) catch return error.ResourceExhausted;

        _ = fs.files.remove(old_path);
        if (fs.files.fetchRemove(new_path)) |replaced| {
            fs.releaseFile(replaced.value);
        }

        fs.gpa.free(old_file.path);
        old_file.path = new_path_copy;
        fs.files.putAssumeCapacity(new_path_copy, old_file);
    }

    fn lessThanEntry(_: void, a: ufsi.DirEntry, b: ufsi.DirEntry) bool {
        return std.mem.order(u8, a.path, b.path) == .lt;
    }
};
