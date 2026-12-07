//! Deliberately deadlocking Wasm guest: receives on an unbuffered channel with no sender.
//! Used in tests to prove Go-style `error.Deadlock` detection in the scheduler.
const cellaris = @import("cellaris_guest");

export fn _start() callconv(.c) i32 {
    const uti = cellaris.UtiClient.discover() orelse return 2;
    const ch = uti.chanCreate(0) catch return 3;
    var buf: [32]u8 = undefined;
    _ = uti.chanRecv(ch, &buf) catch return 4;
    return 0;
}
