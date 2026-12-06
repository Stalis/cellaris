//! Platform Abstraction Layer (PAL) — unifies synchronization and clock
//! primitives across hosted (macOS/Linux) and bare-metal (`freestanding`) builds.
const std = @import("std");
const builtin = @import("builtin");

pub const is_freestanding = builtin.os.tag == .freestanding;
pub const is_hosted = !is_freestanding;
pub const has_host_net = is_hosted;

/// Portable spinlock that works identically on hosted OS threads and
/// bare-metal `freestanding` targets without requiring a `std.Io` handle.
pub const Mutex = struct {
    locked: std.atomic.Value(bool) = .init(false),

    pub const init: Mutex = .{};

    pub fn lock(self: *Mutex) void {
        while (self.locked.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            while (self.locked.load(.monotonic)) {
                std.atomic.spinLoopHint();
            }
        }
    }

    pub fn unlock(self: *Mutex) void {
        self.locked.store(false, .release);
    }
};

/// Portable reader-writer spinlock (`0` = free, `>0` = reader count, `-1` = writer).
pub const RwLock = struct {
    state: std.atomic.Value(i32) = .init(0),

    pub const init: RwLock = .{};

    pub fn lockShared(self: *RwLock) void {
        while (true) {
            const cur = self.state.load(.monotonic);
            if (cur >= 0) {
                if (self.state.cmpxchgWeak(cur, cur + 1, .acquire, .monotonic) == null) return;
            }
            std.atomic.spinLoopHint();
        }
    }

    pub fn unlockShared(self: *RwLock) void {
        _ = self.state.fetchSub(1, .release);
    }

    pub fn lock(self: *RwLock) void {
        while (self.state.cmpxchgWeak(0, -1, .acquire, .monotonic) != null) {
            while (self.state.load(.monotonic) != 0) {
                std.atomic.spinLoopHint();
            }
        }
    }

    pub fn unlock(self: *RwLock) void {
        self.state.store(0, .release);
    }
};

/// Monotonic time and idle-wait capability passed into `Kernel` / `Scheduler`.
pub const Clock = struct {
    ctx: *anyopaque,
    nowMsFn: *const fn (ctx: *anyopaque) u64,
    idleWaitFn: *const fn (ctx: *anyopaque, max_ms: u64) void,

    pub fn nowMs(self: Clock) u64 {
        return self.nowMsFn(self.ctx);
    }

    pub fn idleWait(self: Clock, max_ms: u64) void {
        self.idleWaitFn(self.ctx, max_ms);
    }
};

var noop_clock_dummy: u8 = 0;

fn noopNowMs(_: *anyopaque) u64 {
    return 0;
}

fn noopIdleWait(_: *anyopaque, _: u64) void {
    std.atomic.spinLoopHint();
}

pub fn noopClock() Clock {
    return .{
        .ctx = &noop_clock_dummy,
        .nowMsFn = noopNowMs,
        .idleWaitFn = noopIdleWait,
    };
}

/// Hosted wall-clock backed by `std.Io` (compiled only on hosted platforms).
pub const HostClock = if (is_hosted) struct {
    io: std.Io,
    start_ns: i96,

    pub fn init(io: std.Io) HostClock {
        const now = std.Io.Clock.awake.now(io);
        return .{ .io = io, .start_ns = now.nanoseconds };
    }

    pub fn clock(self: *HostClock) Clock {
        return .{
            .ctx = self,
            .nowMsFn = nowMsCb,
            .idleWaitFn = idleWaitCb,
        };
    }

    fn nowMsCb(ctx: *anyopaque) u64 {
        const self: *HostClock = @ptrCast(@alignCast(ctx));
        const now = std.Io.Clock.awake.now(self.io);
        const diff = now.nanoseconds - self.start_ns;
        if (diff <= 0) return 0;
        return @intCast(@divTrunc(diff, std.time.ns_per_ms));
    }

    fn idleWaitCb(ctx: *anyopaque, max_ms: u64) void {
        const self: *HostClock = @ptrCast(@alignCast(ctx));
        const ms = if (max_ms == 0) 1 else @min(max_ms, 5);
        std.Io.sleep(self.io, std.Io.Duration.fromMilliseconds(@intCast(ms)), .awake) catch {};
    }
} else struct {};
