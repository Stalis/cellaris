//! Demonstrations of the Cellaris protocol architecture.
//!
//! Demonstrates:
//!   Demo A (local):  write, open, chunked read, close, stat over Unix domain sockets.
//!   Demo B (remote): the exact same operations over TCP loopback using the same API.
//!   Demo C (concurrency): pipelined operations without waiting between submissions,
//!            correlating completions as they arrive out of order.
//!
//! Usage:
//!   ufsi-demo --local <unix-uri>
//!   ufsi-demo --remote <tcp-uri>
//!   ufsi-demo --concurrent <uri>
//!   ufsi-demo --all <unix-uri> <tcp-uri>
const std = @import("std");
const Io = std.Io;
const cellaris = @import("cellaris");
const transport = cellaris.transport;
const ufsi_client = cellaris.ufsi_client;
const wire = cellaris.wire;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;

    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 3) {
        std.debug.print("Usage: ufsi-demo [--local <uri>] [--remote <uri>] [--concurrent <uri>] [--all <unix-uri> <tcp-uri>]\n", .{});
        return;
    }

    var stdout_buf: [1024]u8 = undefined;
    var stdout_w = Io.File.stdout().writer(io, &stdout_buf);
    const out = &stdout_w.interface;

    const mode = args[1];
    if (std.mem.eql(u8, mode, "--local")) {
        try runBasicDemo(gpa, io, out, "Demo A: Local Filesystem (Unix domain socket)", args[2]);
    } else if (std.mem.eql(u8, mode, "--remote")) {
        try runBasicDemo(gpa, io, out, "Demo B: Remote Filesystem (TCP)", args[2]);
    } else if (std.mem.eql(u8, mode, "--concurrent")) {
        try runConcurrentDemo(gpa, io, out, "Demo C: Concurrent Out-of-Order Operations", args[2]);
    } else if (std.mem.eql(u8, mode, "--all") and args.len >= 4) {
        try runBasicDemo(gpa, io, out, "Demo A: Local Filesystem (Unix domain socket)", args[2]);
        try runBasicDemo(gpa, io, out, "Demo B: Remote Filesystem (TCP)", args[3]);
        try runConcurrentDemo(gpa, io, out, "Demo C: Concurrent Out-of-Order Operations (Unix)", args[2]);
        try runConcurrentDemo(gpa, io, out, "Demo C: Concurrent Out-of-Order Operations (TCP)", args[3]);
    }
    try out.flush();
}

fn runBasicDemo(gpa: std.mem.Allocator, io: Io, out: *Io.Writer, title: []const u8, uri: []const u8) !void {
    try out.print("\n=== {s} ===\n", .{title});
    try out.print("Connecting to: {s}\n", .{uri});
    try out.flush();

    const ep = try transport.Endpoint.parse(uri, 1);
    var client = try ufsi_client.Client.connect(gpa, io, ep, .{});
    defer client.closeClient();

    const test_path = "/demo-file.txt";
    const sample_data = "Distributed Service-Oriented OS: unified UFSI protocol over local IPC and remote TCP.";

    // 1. Stat before creation
    const st0 = try client.stat(test_path, .none);
    try out.print("1. STAT {s} -> exists={}\n", .{ test_path, st0.exists });

    // 2. Open with create
    const h = try client.open(test_path, .read_write, .{ .create = true }, .none);
    try out.print("2. OPEN {s} -> handle=0x{x}\n", .{ test_path, @intFromEnum(h) });

    // 3. Write
    const written = try client.writeChunk(h, 0, sample_data, .none);
    try out.print("3. WRITE {d} bytes at offset 0\n", .{written});

    // 4. Stat after write
    const st1 = try client.stat(test_path, .none);
    try out.print("4. STAT {s} -> size={d} bytes, kind={t}\n", .{ test_path, st1.size, st1.kind });

    // 5. Read back in chunks
    try out.print("5. READ in 24-byte chunks:\n", .{});
    var offset: u64 = 0;
    var chunk_buf: [24]u8 = undefined;
    var chunk_idx: usize = 0;
    while (true) {
        const res = try client.readChunk(h, offset, &chunk_buf, .none);
        if (res.len == 0) break;
        try out.print("   chunk {d} [off={d} len={d} eof={}]: \"{s}\"\n", .{
            chunk_idx, offset, res.len, res.eof, chunk_buf[0..res.len],
        });
        offset += res.len;
        chunk_idx += 1;
        if (res.eof) break;
    }

    // 6. Whole-file read helper
    const whole = try client.readFile(gpa, test_path, 4096, .none);
    defer gpa.free(whole);
    try out.print("6. WHOLE-FILE READ: \"{s}\"\n", .{whole});

    // 7. Close handle
    try client.closeHandle(h, .none);
    try out.print("7. CLOSE handle 0x{x} -> confirmed\n", .{@intFromEnum(h)});
    try out.print("=== {s} SUCCESS ===\n", .{title});
    try out.flush();
}

fn runConcurrentDemo(gpa: std.mem.Allocator, io: Io, out: *Io.Writer, title: []const u8, uri: []const u8) !void {
    try out.print("\n=== {s} ===\n", .{title});
    try out.print("Connecting to: {s}\n", .{uri});
    try out.flush();

    const ep = try transport.Endpoint.parse(uri, 1);
    var client = try ufsi_client.Client.connect(gpa, io, ep, .{ .max_outstanding = 32 });
    defer client.closeClient();

    const path = "/concurrent-demo.txt";
    const h = try client.open(path, .read_write, .{ .create = true }, .none);
    defer client.closeHandle(h, .none) catch {};

    const count = 8;
    const chunk_size = 16;
    var ids: [count]wire.OperationId = undefined;

    try out.print("Submitting {d} write operations asynchronously without waiting...\n", .{count});
    for (&ids, 0..) |*id, i| {
        var payload: [chunk_size]u8 = undefined;
        @memset(&payload, @as(u8, @intCast('A' + i)));
        id.* = try client.writeAsync(h, i * chunk_size, &payload);
        try out.print("  -> submitted op=0x{x} at offset={d}\n", .{ id.*, i * chunk_size });
    }
    try out.flush();

    try out.print("Collecting completions as they arrive (order determined by workers):\n", .{});
    var collected: usize = 0;
    while (collected < count) : (collected += 1) {
        const finished_id = try client.conn.waitAny(.none);
        const outcome = try client.conn.wait(finished_id, .none);
        switch (outcome) {
            .completed => |c| {
                defer c.deinit(gpa);
                try out.print("  <- completed op=0x{x}\n", .{finished_id});
            },
            .failed => |f| {
                try out.print("  <- failed op=0x{x} code={d}\n", .{ finished_id, @intFromEnum(f.code) });
            },
            .outcome_unknown => {
                try out.print("  <- unknown op=0x{x}\n", .{finished_id});
            },
        }
        try out.flush();
    }

    const final_stat = try client.stat(path, .none);
    try out.print("Final file size: {d} bytes (expected {d})\n", .{ final_stat.size, count * chunk_size });
    try out.print("=== {s} SUCCESS ===\n", .{title});
    try out.flush();
}
