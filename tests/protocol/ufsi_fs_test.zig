const std = @import("std");
const dsos = @import("dsos");
const transport = dsos.transport;
const server_rt = dsos.server_rt;
const ramfs = dsos.ramfs;
const ufsi = dsos.ufsi;
const ufsi_client = dsos.ufsi_client;

fn randomTempSocket(io: std.Io, buf: []u8) ![]const u8 {
    var rand: u64 = 0;
    io.random(std.mem.asBytes(&rand));
    return std.fmt.bufPrint(buf, "/tmp/dsos-ufsifs-{x}.sock", .{rand});
}

test "ufsi: end-to-end open, write, read, close, stat, invalid handle, concurrent clients" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var path_buf: [128]u8 = undefined;
    const sock_path = try randomTempSocket(io, &path_buf);
    defer transport.local.unlink(io, sock_path);

    var fs = ramfs.RamFs.init(gpa, io, .{});
    defer fs.deinit();

    const ServerType = server_rt.Server(ramfs.RamFs);
    const srv_ep: transport.Endpoint = .{ .address = .{ .unix = sock_path }, .id = 1 };
    const srv = try ServerType.init(gpa, io, &fs, srv_ep, .{ .workers = 4, .queue_capacity = 64 });
    defer srv.deinit();
    try srv.start();
    defer srv.stop();

    var c1 = try ufsi_client.Client.connect(gpa, io, srv_ep, .{ .max_outstanding = 16 });
    defer c1.closeClient();
    var c2 = try ufsi_client.Client.connect(gpa, io, srv_ep, .{ .max_outstanding = 16 });
    defer c2.closeClient();

    // 1. Missing file returns NotFound
    try std.testing.expectError(error.NotFound, c1.open("/missing.txt", .read, .{}, .none));

    // 2. Stat missing
    const st0 = try c1.stat("/file.txt", .none);
    try std.testing.expect(!st0.exists);

    // 3. Create and write from c1
    const h1 = try c1.open("/file.txt", .read_write, .{ .create = true }, .none);
    const written = try c1.writeChunk(h1, 0, "Hello, DSOS world!", .none);
    try std.testing.expectEqual(@as(u32, 18), written);

    // 4. Stat now exists with correct size
    const st1 = try c2.stat("/file.txt", .none);
    try std.testing.expect(st1.exists);
    try std.testing.expectEqual(@as(u64, 18), st1.size);

    // 5. Open from c2, read in two chunks
    const h2 = try c2.open("/file.txt", .read, .{}, .none);
    var chunk: [7]u8 = undefined;
    const r1 = try c2.readChunk(h2, 0, &chunk, .none);
    try std.testing.expectEqualStrings("Hello, ", chunk[0..r1.len]);
    try std.testing.expect(!r1.eof);

    const r2 = try c2.readChunk(h2, 7, &chunk, .none);
    try std.testing.expectEqualStrings("DSOS wo", chunk[0..r2.len]);
    try std.testing.expect(!r2.eof);

    var rest_buf: [16]u8 = undefined;
    const r3 = try c2.readChunk(h2, 14, &rest_buf, .none);
    try std.testing.expectEqualStrings("rld!", rest_buf[0..r3.len]);
    try std.testing.expect(r3.eof);

    // 6. Read beyond EOF returns 0 bytes and eof=true
    const r_eof = try c2.readChunk(h2, 100, &rest_buf, .none);
    try std.testing.expectEqual(@as(usize, 0), r_eof.len);
    try std.testing.expect(r_eof.eof);

    // 7. Whole-file helper
    const whole = try c1.readFile(gpa, "/file.txt", 1024, .none);
    defer gpa.free(whole);
    try std.testing.expectEqualStrings("Hello, DSOS world!", whole);

    // 8. Close handle
    try c1.closeHandle(h1, .none);

    // 9. Re-use of closed handle rejected
    try std.testing.expectError(error.InvalidHandle, c1.writeChunk(h1, 0, "nope", .none));

    // 10. Handle from c2 cannot be used by c1 (per-session scoping)
    try std.testing.expectError(error.InvalidHandle, c1.closeHandle(h2, .none));
    try c2.closeHandle(h2, .none);
}
