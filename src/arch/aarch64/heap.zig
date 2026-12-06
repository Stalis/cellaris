//! Coalescing free-list kernel heap allocator (freestanding-safe).
//!
//! Features:
//! * Full `std.mem.Allocator` support (`alloc`, `resize`, `remap`, `free`).
//! * Arbitrary alignment support via per-allocation header back-pointer.
//! * O(1) forward & backward physical coalescing on `free` and in-place
//!   expansion on `resize`, keeping fragmentation low across Wasm service
//!   restarts and `memory.grow` calls.
//! * Header magic validation to catch heap corruption early.
const std = @import("std");
const Alignment = std.mem.Alignment;

const magic_bits: usize = 0xD505_B10C_0000_0000;
const used_bit: usize = 1;

const BlockHeader = struct {
    size: usize,
    prev_size: usize,
    flags: usize,
    prev_free: ?*BlockHeader,
    next_free: ?*BlockHeader,
    _pad: usize = 0, // Keep @sizeOf(BlockHeader) == 48 (16-byte aligned)

    fn isUsed(self: *const BlockHeader) bool {
        return (self.flags & used_bit) != 0;
    }

    fn checkMagic(self: *const BlockHeader) void {
        std.debug.assert((self.flags & ~used_bit) == magic_bits);
    }

    fn setUsed(self: *BlockHeader, used: bool) void {
        self.flags = magic_bits | @as(usize, if (used) used_bit else 0);
    }
};

const header_size = @sizeOf(BlockHeader);
const min_block_size = std.mem.alignForward(usize, header_size + @sizeOf(usize) + 16, 16);

pub const KernelHeap = struct {
    base: usize,
    end: usize,
    free_head: ?*BlockHeader = null,
    bytes_used: usize = 0,
    alloc_count: usize = 0,
    free_count: usize = 0,

    pub fn init(region: []align(16) u8) KernelHeap {
        const start = @intFromPtr(region.ptr);
        const total = std.mem.alignBackward(usize, region.len, 16);
        std.debug.assert(total >= min_block_size);

        const first: *BlockHeader = @ptrFromInt(start);
        first.* = .{
            .size = total,
            .prev_size = 0,
            .flags = magic_bits,
            .prev_free = null,
            .next_free = null,
        };
        return .{
            .base = start,
            .end = start + total,
            .free_head = first,
        };
    }

    pub fn allocator(self: *KernelHeap) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    pub fn totalBytes(self: *const KernelHeap) usize {
        return self.end - self.base;
    }

    pub fn usedBytes(self: *const KernelHeap) usize {
        return self.bytes_used;
    }

    fn nextPhys(self: *const KernelHeap, hdr: *BlockHeader) ?*BlockHeader {
        const next_addr = @intFromPtr(hdr) + hdr.size;
        if (next_addr >= self.end) return null;
        return @ptrFromInt(next_addr);
    }

    fn prevPhys(self: *const KernelHeap, hdr: *BlockHeader) ?*BlockHeader {
        if (hdr.prev_size == 0) return null;
        const prev_addr = @intFromPtr(hdr) - hdr.prev_size;
        if (prev_addr < self.base) return null;
        return @ptrFromInt(prev_addr);
    }

    fn unlinkFree(self: *KernelHeap, hdr: *BlockHeader) void {
        if (hdr.prev_free) |p| {
            p.next_free = hdr.next_free;
        } else {
            self.free_head = hdr.next_free;
        }
        if (hdr.next_free) |n| {
            n.prev_free = hdr.prev_free;
        }
        hdr.prev_free = null;
        hdr.next_free = null;
    }

    fn pushFree(self: *KernelHeap, hdr: *BlockHeader) void {
        hdr.setUsed(false);
        hdr.prev_free = null;
        hdr.next_free = self.free_head;
        if (self.free_head) |old| {
            old.prev_free = hdr;
        }
        self.free_head = hdr;
    }

    fn headerFromPtr(ptr: [*]u8) *BlockHeader {
        const back_ptr: *const *BlockHeader = @ptrFromInt(@intFromPtr(ptr) - @sizeOf(usize));
        const hdr = back_ptr.*;
        hdr.checkMagic();
        return hdr;
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    fn allocFn(ctx: *anyopaque, len: usize, alignment: Alignment, _: usize) ?[*]u8 {
        const self: *KernelHeap = @ptrCast(@alignCast(ctx));
        const req_align = @max(alignment.toByteUnits(), 16);

        var cur = self.free_head;
        while (cur) |hdr| : (cur = hdr.next_free) {
            hdr.checkMagic();
            const blk_start = @intFromPtr(hdr);
            const min_payload = blk_start + header_size + @sizeOf(usize);
            const payload_addr = std.mem.alignForward(usize, min_payload, req_align);
            const needed_end = std.mem.alignForward(usize, payload_addr + len, 16);
            const needed_total = needed_end - blk_start;

            if (hdr.size < needed_total) continue;

            self.unlinkFree(hdr);

            const rem = hdr.size - needed_total;
            if (rem >= min_block_size) {
                const split: *BlockHeader = @ptrFromInt(blk_start + needed_total);
                split.* = .{
                    .size = rem,
                    .prev_size = needed_total,
                    .flags = magic_bits,
                    .prev_free = null,
                    .next_free = null,
                };
                hdr.size = needed_total;
                if (self.nextPhys(split)) |after| {
                    after.checkMagic();
                    after.prev_size = rem;
                }
                self.pushFree(split);
            }

            hdr.setUsed(true);
            const back_ptr: **BlockHeader = @ptrFromInt(payload_addr - @sizeOf(usize));
            back_ptr.* = hdr;

            self.bytes_used += hdr.size;
            self.alloc_count += 1;
            return @ptrFromInt(payload_addr);
        }
        return null;
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, _: Alignment, new_len: usize, _: usize) bool {
        const self: *KernelHeap = @ptrCast(@alignCast(ctx));
        const hdr = headerFromPtr(memory.ptr);
        std.debug.assert(hdr.isUsed());

        const blk_start = @intFromPtr(hdr);
        const payload_addr = @intFromPtr(memory.ptr);
        const needed_end = std.mem.alignForward(usize, payload_addr + new_len, 16);
        const needed_total = needed_end - blk_start;

        if (needed_total <= hdr.size) {
            // Optional split on large shrink
            const rem = hdr.size - needed_total;
            if (rem >= min_block_size) {
                const split: *BlockHeader = @ptrFromInt(blk_start + needed_total);
                split.* = .{
                    .size = rem,
                    .prev_size = needed_total,
                    .flags = magic_bits,
                    .prev_free = null,
                    .next_free = null,
                };
                hdr.size = needed_total;
                self.bytes_used -= rem;
                if (self.nextPhys(split)) |after| {
                    after.checkMagic();
                    if (!after.isUsed()) {
                        self.unlinkFree(after);
                        split.size += after.size;
                    }
                    if (self.nextPhys(split)) |after2| {
                        after2.prev_size = split.size;
                    }
                }
                self.pushFree(split);
            }
            return true;
        }

        // Try in-place expansion into immediately following free block
        const next = self.nextPhys(hdr) orelse return false;
        next.checkMagic();
        if (next.isUsed()) return false;
        const combined = hdr.size + next.size;
        if (combined < needed_total) return false;

        self.unlinkFree(next);
        const old_size = hdr.size;
        const rem = combined - needed_total;
        if (rem >= min_block_size) {
            const split: *BlockHeader = @ptrFromInt(blk_start + needed_total);
            split.* = .{
                .size = rem,
                .prev_size = needed_total,
                .flags = magic_bits,
                .prev_free = null,
                .next_free = null,
            };
            hdr.size = needed_total;
            if (self.nextPhys(split)) |after| {
                after.prev_size = rem;
            }
            self.pushFree(split);
        } else {
            hdr.size = combined;
            if (self.nextPhys(hdr)) |after| {
                after.prev_size = combined;
            }
        }
        self.bytes_used += hdr.size - old_size;
        return true;
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        if (resizeFn(ctx, memory, alignment, new_len, ret_addr)) {
            return memory.ptr;
        }
        return null;
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, _: Alignment, _: usize) void {
        const self: *KernelHeap = @ptrCast(@alignCast(ctx));
        var hdr = headerFromPtr(memory.ptr);
        std.debug.assert(hdr.isUsed());

        self.bytes_used -= hdr.size;
        self.free_count += 1;
        hdr.setUsed(false);

        // Coalesce forward
        if (self.nextPhys(hdr)) |next| {
            next.checkMagic();
            if (!next.isUsed()) {
                self.unlinkFree(next);
                hdr.size += next.size;
            }
        }

        // Coalesce backward
        if (self.prevPhys(hdr)) |prev| {
            prev.checkMagic();
            if (!prev.isUsed()) {
                self.unlinkFree(prev);
                prev.size += hdr.size;
                hdr = prev;
            }
        }

        if (self.nextPhys(hdr)) |after| {
            after.checkMagic();
            after.prev_size = hdr.size;
        }

        self.pushFree(hdr);
    }
};
