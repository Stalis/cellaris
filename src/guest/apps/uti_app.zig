//! Sandboxed Cellaris WebAssembly guest exercising Go-style goroutines via UTI v1.
//!
//! Demonstrates inside a single `wasm32-freestanding` binary:
//!   1. `selfId()` and `spawn()` with isolated per-goroutine shadow stacks.
//!   2. Unbuffered channel (`capacity = 0`) synchronous rendezvous.
//!   3. Buffered channel fan-in (`capacity = 4`) + `chanClose()` drain semantics.
//!   4. Go-style `select` (`chanSelect`), both non-blocking (`default`) and
//!      blocking with timer-ordered goroutines (`sleep`).
//!   5. Fuel-quantum preemption: a CPU-heavy goroutine without `yield()` is
//!      preempted fairly so sibling goroutines complete without starvation.
const std = @import("std");
const cellaris = @import("cellaris_guest");
const uti = cellaris.uti;

var g_uti: cellaris.UtiClient = undefined;
var g_preempt_seen: u32 = 0;

export fn _start() callconv(.c) i32 {
    run() catch |err| {
        cellaris.logFmt("uti guest error: {s}", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn rendezvousProducer(chan_raw: u64) callconv(.c) i64 {
    const ch: uti.ChanHandle = @enumFromInt(chan_raw);
    const my_id = g_uti.selfId() catch return -1;
    cellaris.logFmt("  [g={d}] rendezvous producer starting", .{my_id});
    g_uti.chanSend(ch, "msg-1") catch return -2;
    g_uti.chanSend(ch, "msg-2") catch return -3;
    g_uti.chanSend(ch, "msg-3") catch return -4;
    return 300;
}

fn fanInWorker(chan_raw: u64) callconv(.c) i64 {
    const ch: uti.ChanHandle = @enumFromInt(chan_raw);
    const my_id = g_uti.selfId() catch return -1;
    var buf: [32]u8 = undefined;
    const m1 = std.fmt.bufPrint(&buf, "w{d}:a", .{my_id}) catch return -2;
    g_uti.chanSend(ch, m1) catch return -3;
    g_uti.yield() catch return -4;
    const m2 = std.fmt.bufPrint(&buf, "w{d}:b", .{my_id}) catch return -5;
    g_uti.chanSend(ch, m2) catch return -6;
    return @intCast(my_id * 10);
}

fn slowSender(chan_raw: u64) callconv(.c) i64 {
    const ch: uti.ChanHandle = @enumFromInt(chan_raw);
    g_uti.sleep(50) catch return -1;
    g_uti.chanSend(ch, "from-slow") catch return -2;
    return 1;
}

fn fastSender(chan_raw: u64) callconv(.c) i64 {
    const ch: uti.ChanHandle = @enumFromInt(chan_raw);
    g_uti.sleep(10) catch return -1;
    g_uti.chanSend(ch, "from-fast") catch return -2;
    return 2;
}

fn cpuHogWorker(done_chan_raw: u64) callconv(.c) i64 {
    // Tight loop WITHOUT calling yield() — relies on fuel-quantum preemption!
    // Volatile sink prevents LLVM from constant-folding the loop away.
    var acc: u64 = 0;
    const sink: *volatile u64 = &acc;
    var i: u64 = 0;
    while (i < 5000) : (i += 1) {
        sink.* = sink.* +% (i *% 3 +% 1);
    }
    const ch: uti.ChanHandle = @enumFromInt(done_chan_raw);
    g_uti.chanSend(ch, "hog-done") catch return -1;
    return @intCast(sink.* & 0xffff);
}

fn nimbleWorker(done_chan_raw: u64) callconv(.c) i64 {
    g_preempt_seen += 1;
    const ch: uti.ChanHandle = @enumFromInt(done_chan_raw);
    g_uti.chanSend(ch, "nimble-done") catch return -1;
    return 77;
}

fn run() !void {
    cellaris.logStr("UTI goroutine Wasm guest starting...");

    g_uti = cellaris.UtiClient.discover() orelse {
        cellaris.logStr("No UTI v1 capability granted!");
        return error.AbiFailed;
    };

    const main_id = try g_uti.selfId();
    if (main_id != 1) return error.ProtocolError;
    cellaris.logFmt("1. Main goroutine id={d}", .{main_id});

    // 2. Unbuffered channel rendezvous (capacity = 0)
    const rch = try g_uti.chanCreate(0);
    const prod_gid = try g_uti.spawn(&rendezvousProducer, @intFromEnum(rch));
    var buf: [64]u8 = undefined;

    const r1 = (try g_uti.chanRecv(rch, &buf)) orelse return error.ProtocolError;
    if (!std.mem.eql(u8, r1, "msg-1")) return error.ProtocolError;
    const r2 = (try g_uti.chanRecv(rch, &buf)) orelse return error.ProtocolError;
    if (!std.mem.eql(u8, r2, "msg-2")) return error.ProtocolError;
    const r3 = (try g_uti.chanRecv(rch, &buf)) orelse return error.ProtocolError;
    if (!std.mem.eql(u8, r3, "msg-3")) return error.ProtocolError;

    const prod_ret = try g_uti.join(prod_gid);
    if (prod_ret != 300) return error.ProtocolError;
    cellaris.logFmt("2. Unbuffered rendezvous OK (3 msgs, join={d})", .{prod_ret});

    // 3. Buffered channel fan-in + close + drain
    const bch = try g_uti.chanCreate(4);
    const w1 = try g_uti.spawn(&fanInWorker, @intFromEnum(bch));
    const w2 = try g_uti.spawn(&fanInWorker, @intFromEnum(bch));
    _ = try g_uti.join(w1);
    _ = try g_uti.join(w2);
    try g_uti.chanClose(bch);

    var drained: usize = 0;
    while (try g_uti.chanRecv(bch, &buf)) |_| {
        drained += 1;
    }
    if (drained != 4) return error.ProtocolError;
    // Sending on closed channel must fail with ChannelClosed
    if (g_uti.chanSend(bch, "nope")) |_| {
        return error.ProtocolError;
    } else |err| {
        if (err != error.ChannelClosed) return err;
    }
    cellaris.logFmt("3. Buffered fan-in & close drain OK ({d} msgs)", .{drained});

    // 4. Go-style select (non-blocking default + blocking timer race)
    const ch_slow = try g_uti.chanCreate(0);
    const ch_fast = try g_uti.chanCreate(0);
    const arms = [_]uti.SelectArm{
        .{ .kind = .recv, .handle = ch_slow },
        .{ .kind = .recv, .handle = ch_fast },
    };

    const def_res = try g_uti.chanSelect(true, &arms, &buf);
    if (!def_res.isDefault()) return error.ProtocolError;

    const g_slow = try g_uti.spawn(&slowSender, @intFromEnum(ch_slow));
    const g_fast = try g_uti.spawn(&fastSender, @intFromEnum(ch_fast));

    const first = try g_uti.chanSelect(false, &arms, &buf);
    if (first.selected_arm != 1 or !std.mem.eql(u8, first.data, "from-fast")) return error.ProtocolError;

    const second = try g_uti.chanSelect(false, &arms, &buf);
    if (second.selected_arm != 0 or !std.mem.eql(u8, second.data, "from-slow")) return error.ProtocolError;

    _ = try g_uti.join(g_slow);
    _ = try g_uti.join(g_fast);
    cellaris.logStr("4. Go select (default + blocking fast/slow) OK");

    // 5. Fuel-quantum preemption: CPU hog vs nimble sibling
    const pch = try g_uti.chanCreate(2);
    const g_hog = try g_uti.spawn(&cpuHogWorker, @intFromEnum(pch));
    const g_nimble = try g_uti.spawn(&nimbleWorker, @intFromEnum(pch));

    const p1 = (try g_uti.chanRecv(pch, &buf)) orelse return error.ProtocolError;
    if (!std.mem.eql(u8, p1, "nimble-done")) return error.ProtocolError;
    const p2 = (try g_uti.chanRecv(pch, &buf)) orelse return error.ProtocolError;
    if (!std.mem.eql(u8, p2, "hog-done")) return error.ProtocolError;

    _ = try g_uti.join(g_hog);
    const n_ret = try g_uti.join(g_nimble);
    if (n_ret != 77 or g_preempt_seen != 1) return error.ProtocolError;
    cellaris.logStr("5. Fuel-quantum preemption verified (nimble finished ahead of CPU hog)!");
    cellaris.logStr("UTI goroutine Wasm guest completed successfully!");
}
