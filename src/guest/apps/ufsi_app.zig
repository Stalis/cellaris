//! Sandboxed Cellaris WebAssembly guest application (`wasm32-freestanding`).
//!
//! Exercises the UFSI v1 protocol purely through the capability-based Cellaris
//! Host ABI. Cannot perform POSIX syscalls, WASI calls, or raw I/O.
const std = @import("std");
const cellaris = @import("cellaris_guest");

export fn _start() callconv(.c) i32 {
    run() catch |err| {
        cellaris.logFmt("guest error: {s}", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn run() !void {
    cellaris.logStr("Wasm guest starting...");

    const fs = cellaris.UfsiClient.discover() orelse {
        cellaris.logStr("No UFSI v1 capability granted!");
        return error.AbiFailed;
    };
    cellaris.logFmt("Discovered UFSI v1 on cap={d}", .{fs.cap_id});

    const path = "/wasm-hello.txt";
    const expected = "Hello from sandboxed Cellaris WebAssembly guest!";

    // 1. Stat before creation
    const st0 = try fs.stat(path);
    if (st0.exists) return error.ProtocolError;
    cellaris.logStr("1. STAT before create: exists=false");

    // 2. Open with create + write
    const handle = try fs.open(path, .read_write, .{ .create = true });
    cellaris.logFmt("2. OPEN {s} -> handle=0x{x}", .{ path, @intFromEnum(handle) });

    const written = try fs.writeChunk(handle, 0, expected);
    if (written != expected.len) return error.ProtocolError;
    cellaris.logFmt("3. WRITE {d} bytes", .{written});

    // 3. Stat after write
    const st1 = try fs.stat(path);
    if (!st1.exists or st1.size != expected.len) return error.ProtocolError;
    cellaris.logFmt("4. STAT after write: size={d}", .{st1.size});

    // 4. Chunked read and verification
    var read_back: [64]u8 = undefined;
    var offset: u64 = 0;
    var total: usize = 0;
    while (true) {
        var chunk: [16]u8 = undefined;
        const r = try fs.readChunk(handle, offset, &chunk);
        if (r.len == 0) break;
        @memcpy(read_back[total..][0..r.len], chunk[0..r.len]);
        total += r.len;
        offset += r.len;
        if (r.eof) break;
    }
    if (!std.mem.eql(u8, read_back[0..total], expected)) return error.ProtocolError;
    cellaris.logFmt("5. READ verified: \"{s}\"", .{read_back[0..total]});

    // 5. Async pipelining via submit + wait_any
    const op1 = try fs.statAsync(path);
    const op2 = try fs.statAsync("/nonexistent-a.txt");
    const op3 = try fs.statAsync("/nonexistent-b.txt");
    _ = .{ op1, op2, op3 };

    var completed: usize = 0;
    while (completed < 3) : (completed += 1) {
        const done_id = try cellaris.waitAnyRaw(fs.cap_id, -1);
        var buf: [64]u8 = undefined;
        const w = try cellaris.waitRaw(fs.cap_id, done_id, -1, &buf);
        if (w.meta.kind != 0) return error.ServiceFailed;
    }
    cellaris.logStr("6. Pipelined 3 async STAT ops via wait_any: OK");

    // 6. Close handle and verify stale handle rejection
    try fs.close(handle);
    if (fs.writeChunk(handle, 0, "stale")) |_| {
        return error.ProtocolError;
    } else |err| {
        if (err != error.InvalidHandle) return err;
    }
    cellaris.logStr("7. CLOSE & stale handle rejection: OK");
    cellaris.logStr("Wasm guest completed successfully!");
}
