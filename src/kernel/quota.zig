//! Per-service memory quota allocator (UMI foundation).
//!
//! Wraps any parent `std.mem.Allocator` and enforces a strict byte budget so an
//! untrusted Wasm service (via `memory.grow`, goroutines, or channel floods)
//! cannot exhaust the bare-metal kernel heap.
const std = @import("std");
const Alignment = std.mem.Alignment;

pub const QuotaAllocator = struct {
    parent: std.mem.Allocator,
    limit_bytes: usize,
    used_bytes: std.atomic.Value(usize) = .init(0),
    peak_bytes: std.atomic.Value(usize) = .init(0),

    pub fn init(parent: std.mem.Allocator, limit_bytes: usize) QuotaAllocator {
        return .{
            .parent = parent,
            .limit_bytes = limit_bytes,
        };
    }

    pub fn allocator(self: *QuotaAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    pub fn used(self: *const QuotaAllocator) usize {
        return self.used_bytes.load(.acquire);
    }

    pub fn peak(self: *const QuotaAllocator) usize {
        return self.peak_bytes.load(.acquire);
    }

    fn tryReserve(self: *QuotaAllocator, delta: usize) bool {
        if (delta == 0) return true;
        while (true) {
            const cur = self.used_bytes.load(.monotonic);
            const next = std.math.add(usize, cur, delta) catch return false;
            if (next > self.limit_bytes) return false;
            if (self.used_bytes.cmpxchgWeak(cur, next, .acq_rel, .monotonic) == null) {
                self.updatePeak(next);
                return true;
            }
        }
    }

    fn release(self: *QuotaAllocator, delta: usize) void {
        if (delta == 0) return;
        _ = self.used_bytes.fetchSub(delta, .release);
    }

    fn updatePeak(self: *QuotaAllocator, val: usize) void {
        var cur = self.peak_bytes.load(.monotonic);
        while (val > cur) {
            if (self.peak_bytes.cmpxchgWeak(cur, val, .acq_rel, .monotonic)) |actual| {
                cur = actual;
            } else {
                break;
            }
        }
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    fn allocFn(ctx: *anyopaque, len: usize, alignment: Alignment, ret_addr: usize) ?[*]u8 {
        const self: *QuotaAllocator = @ptrCast(@alignCast(ctx));
        if (!self.tryReserve(len)) return null;
        const ptr = self.parent.rawAlloc(len, alignment, ret_addr) orelse {
            self.release(len);
            return null;
        };
        return ptr;
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *QuotaAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) {
            const delta = new_len - memory.len;
            if (!self.tryReserve(delta)) return false;
            if (!self.parent.rawResize(memory, alignment, new_len, ret_addr)) {
                self.release(delta);
                return false;
            }
            return true;
        }
        const ok = self.parent.rawResize(memory, alignment, new_len, ret_addr);
        if (ok and new_len < memory.len) {
            self.release(memory.len - new_len);
        }
        return ok;
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *QuotaAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) {
            const delta = new_len - memory.len;
            if (!self.tryReserve(delta)) return null;
            const ptr = self.parent.rawRemap(memory, alignment, new_len, ret_addr) orelse {
                self.release(delta);
                return null;
            };
            return ptr;
        }
        const ptr = self.parent.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        if (new_len < memory.len) {
            self.release(memory.len - new_len);
        }
        return ptr;
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: Alignment, ret_addr: usize) void {
        const self: *QuotaAllocator = @ptrCast(@alignCast(ctx));
        self.parent.rawFree(memory, alignment, ret_addr);
        self.release(memory.len);
    }
};
