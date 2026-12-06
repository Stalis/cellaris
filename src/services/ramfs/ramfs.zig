//! Layer D — in-memory filesystem implementing UFSI v1.
//!
//! Features:
//! * Pure filesystem logic; independent of sockets, TCP, or wire framing.
//! * Flat path namespace (validated by `ufsi.validPath`).
//! * Per-connection session state: open file descriptor table.
//! * Concurrency:
//!   - `namespace_mutex` protects the file map, file creation, and byte totals.
//!   - Per-file `Io.RwLock` serializes concurrent readers vs writers.
//!   - Per-session `mutex` protects descriptor allocation and lookup so
//!     concurrent operations on the same connection do not race.
//! * Descriptors are opaque `u64`: (generation << 16) | slot_index. Reused
//!   slots reject stale handles without collisions. Zero is never valid.
//! * Clean EOF: reads at or past size return 0 bytes and eof=true.
const std = @import("std");
const Io = std.Io;
const wire = @import("../../protocols/core/wire.zig");
const ufsi = @import("../../protocols/ufsi/v1.zig");

pub const interface = ufsi.interface_id;
pub const interface_version = ufsi.version;

pub const Options = struct {
    max_files: usize = 256,
    max_file_size: usize = 4 * 1024 * 1024,
    max_total_bytes: usize = 16 * 1024 * 1024,
    max_open_per_session: u16 = 32,
};

pub const File = struct {
    rwlock: Io.RwLock = .init,
    path: []const u8,
    data: std.ArrayListUnmanaged(u8) = .empty,
};

const HandleSlot = struct {
    file: ?*File = null,
    mode: ufsi.AccessMode = .read,
    generation: u48 = 1,
};

pub const SessionState = struct {
    mutex: Io.Mutex = .init,
    slots: []HandleSlot,
};

pub const RamFs = struct {
    gpa: std.mem.Allocator,
    io: Io,
    options: Options,
    namespace_mutex: Io.Mutex = .init,
    files: std.StringHashMapUnmanaged(*File) = .empty,
    total_bytes: usize = 0,
    pub const interface = ufsi.interface_id;
    pub const interface_version = ufsi.version;
    pub const Session = SessionState;

    pub fn init(gpa: std.mem.Allocator, io: Io, options: Options) RamFs {
        return .{ .gpa = gpa, .io = io, .options = options };
    }

    pub fn deinit(fs: *RamFs) void {
        var it = fs.files.valueIterator();
        while (it.next()) |f| {
            f.*.data.deinit(fs.gpa);
            fs.gpa.free(f.*.path);
            fs.gpa.destroy(f.*);
        }
        fs.files.deinit(fs.gpa);
        fs.* = undefined;
    }

    pub fn initSession(fs: *RamFs, session: *Session) void {
        const slots = fs.gpa.alloc(HandleSlot, fs.options.max_open_per_session) catch @panic("oom in initSession");
        @memset(slots, .{});
        session.* = .{ .slots = slots };
    }

    pub fn deinitSession(fs: *RamFs, session: *Session) void {
        fs.gpa.free(session.slots);
        session.* = undefined;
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
        const io = fs.io;
        fs.namespace_mutex.lockUncancelable(io);
        defer fs.namespace_mutex.unlock(io);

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
            f.rwlock.lockUncancelable(io);
            defer f.rwlock.unlock(io);
            fs.total_bytes -= f.data.items.len;
            f.data.shrinkRetainingCapacity(0);
        }

        session.mutex.lockUncancelable(io);
        defer session.mutex.unlock(io);
        const idx = for (session.slots, 0..) |s, i| {
            if (s.file == null) break i;
        } else return error.ResourceExhausted;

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
        const io = fs.io;
        session.mutex.lockUncancelable(io);
        const slot = fs.lookupSlot(session, handle_val) orelse {
            session.mutex.unlock(io);
            return error.InvalidHandle;
        };
        if (!slot.mode.canRead()) {
            session.mutex.unlock(io);
            return error.PermissionDenied;
        }
        const file = slot.file.?;
        session.mutex.unlock(io);

        file.rwlock.lockSharedUncancelable(io);
        defer file.rwlock.unlockShared(io);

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
        const io = fs.io;
        session.mutex.lockUncancelable(io);
        const slot = fs.lookupSlot(session, handle_val) orelse {
            session.mutex.unlock(io);
            return error.InvalidHandle;
        };
        if (!slot.mode.canWrite()) {
            session.mutex.unlock(io);
            return error.PermissionDenied;
        }
        const file = slot.file.?;
        session.mutex.unlock(io);

        file.rwlock.lockUncancelable(io);
        defer file.rwlock.unlock(io);

        // No sparse holes.
        if (offset > file.data.items.len) return error.InvalidOffset;
        const new_end = offset + data.len;
        const growth: usize = if (new_end > file.data.items.len) new_end - file.data.items.len else 0;
        if (growth > 0) {
            fs.namespace_mutex.lockUncancelable(io);
            const total = fs.total_bytes + growth;
            if (total > fs.options.max_total_bytes) {
                fs.namespace_mutex.unlock(io);
                return error.ResourceExhausted;
            }
            fs.total_bytes = total;
            fs.namespace_mutex.unlock(io);
            file.data.resize(fs.gpa, new_end) catch {
                fs.namespace_mutex.lockUncancelable(io);
                fs.total_bytes -= growth;
                fs.namespace_mutex.unlock(io);
                return error.ResourceExhausted;
            };
        }
        @memcpy(file.data.items[offset..][0..data.len], data);
        return @intCast(data.len);
    }

    pub fn close(fs: *RamFs, session: *Session, handle_val: ufsi.FileHandle) ufsi.ImplError!void {
        const io = fs.io;
        session.mutex.lockUncancelable(io);
        defer session.mutex.unlock(io);
        const slot = fs.lookupSlot(session, handle_val) orelse return error.InvalidHandle;
        slot.file = null;
        slot.generation +%= 1;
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

    pub fn stat(fs: *RamFs, path: []const u8) ufsi.Stat {
        fs.namespace_mutex.lockUncancelable(fs.io);
        defer fs.namespace_mutex.unlock(fs.io);
        const f = fs.files.get(path) orelse return .{ .exists = false, .kind = .none, .size = 0 };
        return .{ .exists = true, .kind = .regular, .size = f.data.items.len };
    }
};
