const std = @import("std");
const cellaris = @import("cellaris");
const transport = cellaris.transport;
const server_rt = cellaris.server_rt;
const ramfs = cellaris.ramfs;
const ufsi = cellaris.ufsi;
const ufsi_client = cellaris.ufsi_client;

fn randomTempSocket(io: std.Io, buf: []u8) ![]const u8 {
    var rand: u64 = 0;
    io.random(std.mem.asBytes(&rand));
    return std.fmt.bufPrint(buf, "/tmp/cellaris-ufsifs-{x}.sock", .{rand});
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
    const written = try c1.writeChunk(h1, 0, "Hello, Cellaris world!", .none);
    try std.testing.expectEqual(@as(u32, 22), written);

    // 4. Stat now exists with correct size
    const st1 = try c2.stat("/file.txt", .none);
    try std.testing.expect(st1.exists);
    try std.testing.expectEqual(@as(u64, 22), st1.size);

    // 5. Open from c2, read in two chunks
    const h2 = try c2.open("/file.txt", .read, .{}, .none);
    var chunk: [7]u8 = undefined;
    const r1 = try c2.readChunk(h2, 0, &chunk, .none);
    try std.testing.expectEqualStrings("Hello, ", chunk[0..r1.len]);
    try std.testing.expect(!r1.eof);

    const r2 = try c2.readChunk(h2, 7, &chunk, .none);
    try std.testing.expectEqualStrings("Cellari", chunk[0..r2.len]);
    try std.testing.expect(!r2.eof);

    var rest_buf: [16]u8 = undefined;
    const r3 = try c2.readChunk(h2, 14, &rest_buf, .none);
    try std.testing.expectEqualStrings("s world!", rest_buf[0..r3.len]);
    try std.testing.expect(r3.eof);

    // 6. Read beyond EOF returns 0 bytes and eof=true
    const r_eof = try c2.readChunk(h2, 100, &rest_buf, .none);
    try std.testing.expectEqual(@as(usize, 0), r_eof.len);
    try std.testing.expect(r_eof.eof);

    // 7. Whole-file helper
    const whole = try c1.readFile(gpa, "/file.txt", 1024, .none);
    defer gpa.free(whole);
    try std.testing.expectEqualStrings("Hello, Cellaris world!", whole);

    // 8. Close handle
    try c1.closeHandle(h1, .none);

    // 9. Re-use of closed handle rejected
    try std.testing.expectError(error.InvalidHandle, c1.writeChunk(h1, 0, "nope", .none));

    // 10. Handle from c2 cannot be used by c1 (per-session scoping)
    try std.testing.expectError(error.InvalidHandle, c1.closeHandle(h2, .none));
    try c2.closeHandle(h2, .none);
}

test "ufsi: list, rename, remove, and unlink-while-open refcounting" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var path_buf: [128]u8 = undefined;
    const sock_path = try randomTempSocket(io, &path_buf);
    defer transport.local.unlink(io, sock_path);

    var fs = ramfs.RamFs.init(gpa, io, .{});
    defer fs.deinit();

    const ServerType = server_rt.Server(ramfs.RamFs);
    const srv_ep: transport.Endpoint = .{ .address = .{ .unix = sock_path }, .id = 2 };
    const srv = try ServerType.init(gpa, io, &fs, srv_ep, .{ .workers = 2, .queue_capacity = 32 });
    defer srv.deinit();
    try srv.start();
    defer srv.stop();

    var c1 = try ufsi_client.Client.connect(gpa, io, srv_ep, .{ .max_outstanding = 16 });
    defer c1.closeClient();
    var c2 = try ufsi_client.Client.connect(gpa, io, srv_ep, .{ .max_outstanding = 16 });
    defer c2.closeClient();

    // Seed three files
    inline for (.{
        .{ "/beta.txt", "beta-body" },
        .{ "/alpha.txt", "alpha" },
        .{ "/app-cfg.txt", "k=v" },
    }) |item| {
        const h = try c1.open(item[0], .write, .{ .create = true, .truncate = true }, .none);
        _ = try c1.writeChunk(h, 0, item[1], .none);
        try c1.closeHandle(h, .none);
    }

    // List all (must be sorted)
    const all = try c1.list(gpa, "", .none);
    defer {
        for (all) |e| gpa.free(e.path);
        gpa.free(all);
    }
    try std.testing.expectEqual(@as(usize, 3), all.len);
    try std.testing.expectEqualStrings("/alpha.txt", all[0].path);
    try std.testing.expectEqual(@as(u64, 5), all[0].size);
    try std.testing.expectEqualStrings("/app-cfg.txt", all[1].path);
    try std.testing.expectEqualStrings("/beta.txt", all[2].path);
    try std.testing.expectEqual(@as(u64, 9), all[2].size);

    // List with prefix
    const filtered = try c1.list(gpa, "/a", .none);
    defer {
        for (filtered) |e| gpa.free(e.path);
        gpa.free(filtered);
    }
    try std.testing.expectEqual(@as(usize, 2), filtered.len);
    try std.testing.expectEqualStrings("/alpha.txt", filtered[0].path);
    try std.testing.expectEqualStrings("/app-cfg.txt", filtered[1].path);

    // Rename /beta.txt -> /gamma.txt
    try c1.rename("/beta.txt", "/gamma.txt", .none);
    try std.testing.expect(!(try c1.stat("/beta.txt", .none)).exists);
    try std.testing.expect((try c1.stat("/gamma.txt", .none)).exists);
    try std.testing.expectError(error.NotFound, c1.rename("/missing.txt", "/z.txt", .none));

    // Unlink-while-open: c2 holds handle to /gamma.txt while c1 removes it
    const open_h = try c2.open("/gamma.txt", .read, .{}, .none);
    try c1.remove("/gamma.txt", .none);
    try std.testing.expect(!(try c1.stat("/gamma.txt", .none)).exists);
    try std.testing.expectError(error.NotFound, c1.remove("/gamma.txt", .none));

    // Existing open handle must still read intact bytes until closed
    var read_buf: [32]u8 = undefined;
    const got = try c2.readChunk(open_h, 0, &read_buf, .none);
    try std.testing.expectEqualStrings("beta-body", read_buf[0..got.len]);
    try std.testing.expect(got.eof);
    try c2.closeHandle(open_h, .none);

    // Atomic rename overwrite onto existing target (/app-cfg.txt -> /alpha.txt)
    try c1.rename("/app-cfg.txt", "/alpha.txt", .none);
    try std.testing.expect(!(try c1.stat("/app-cfg.txt", .none)).exists);
    const overwritten = try c1.readFile(gpa, "/alpha.txt", 128, .none);
    defer gpa.free(overwritten);
    try std.testing.expectEqualStrings("k=v", overwritten);
}
