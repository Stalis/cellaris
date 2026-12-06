//! ARM64 Architected Generic Timer (`CNTPCT_EL0` / `CNTFRQ_EL0`).
const std = @import("std");
const pal = @import("kernel_core").pal;

pub fn frequencyHz() u64 {
    return asm volatile ("mrs %[ret], cntfrq_el0"
        : [ret] "=r" (-> u64),
    );
}

pub fn counter() u64 {
    return asm volatile ("mrs %[ret], cntpct_el0"
        : [ret] "=r" (-> u64),
    );
}

var boot_count: u64 = 0;
var freq_hz: u64 = 62_500_000;

pub fn init() void {
    const f = frequencyHz();
    freq_hz = if (f > 0) f else 62_500_000;
    boot_count = counter();
}

pub fn nowMs() u64 {
    const ticks = counter() -| boot_count;
    return @intCast((@as(u128, ticks) * 1000) / @as(u128, freq_hz));
}

var clock_dummy: u8 = 0;

fn nowMsCb(_: *anyopaque) u64 {
    return nowMs();
}

fn idleWaitCb(_: *anyopaque, max_ms: u64) void {
    // Brief polite spin-yield so UART polling remains immediately responsive
    // while avoiding hammering MMIO registers.
    const limit_ms = if (max_ms == 0) 1 else @min(max_ms, 1);
    const start = nowMs();
    var spins: usize = 0;
    while (spins < 1024 and (nowMs() -| start) < limit_ms) : (spins += 1) {
        asm volatile ("yield");
    }
}

pub fn clock() pal.Clock {
    return .{
        .ctx = &clock_dummy,
        .nowMsFn = nowMsCb,
        .idleWaitFn = idleWaitCb,
    };
}
