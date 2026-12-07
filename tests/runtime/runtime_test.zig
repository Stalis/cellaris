const std = @import("std");
const cellaris = @import("cellaris");
const wire = cellaris.wire;
const transport = cellaris.transport;
const client_rt = cellaris.client_rt;
const server_rt = cellaris.server_rt;
const ramfs = cellaris.ramfs;
const ufsi = cellaris.ufsi;
const ufsi_client = cellaris.ufsi_client;

fn randomTempSocket(io: std.Io, buf: []u8) ![]const u8 {
    var rand: u64 = 0;
    io.random(std.mem.asBytes(&rand));
    return std.fmt.bufPrint(buf, "/tmp/cellaris-test-{x}.sock", .{rand});
}

test "runtime: concurrent operations with out-of-order completion" {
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

    // Client connects
    var client = try ufsi_client.Client.connect(gpa, io, srv_ep, .{ .max_outstanding = 32 });
    defer client.closeClient();

    const h = try client.open("/concurrency.txt", .read_write, .{ .create = true }, .none);
    defer client.closeHandle(h, .none) catch {};

    // Submit 10 writes concurrently without waiting between submissions
    var op_ids: [10]wire.OperationId = undefined;
    for (&op_ids, 0..) |*id, i| {
        const chunk = "chunk-data-";
        id.* = try client.writeAsync(h, i * chunk.len, chunk);
    }

    // Collect completions via waitAny to observe out-of-order resolution
    var completed: usize = 0;
    while (completed < op_ids.len) : (completed += 1) {
        const finished_id = try client.conn.waitAny(.none);
        const outcome = try client.conn.wait(finished_id, .none);
        switch (outcome) {
            .completed => |c| {
                defer c.deinit(gpa);
                const res = try ufsi.decodeResult(.write, c.payload);
                try std.testing.expectEqual(@as(u32, 11), res.write);
            },
            else => return error.TestUnexpectedOutcome,
        }
    }
}

test "runtime: queue saturation backpressure" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var path_buf: [128]u8 = undefined;
    const sock_path = try randomTempSocket(io, &path_buf);
    defer transport.local.unlink(io, sock_path);

    var fs = ramfs.RamFs.init(gpa, io, .{});
    defer fs.deinit();

    const ServerType = server_rt.Server(ramfs.RamFs);
    const srv_ep: transport.Endpoint = .{ .address = .{ .unix = sock_path }, .id = 1 };
    // Small queue + delay to reliably fill it
    const srv = try ServerType.init(gpa, io, &fs, srv_ep, .{
        .workers = 1,
        .queue_capacity = 2,
        .injected_delay = std.Io.Duration.fromMilliseconds(40),
    });
    defer srv.deinit();
    try srv.start();
    defer srv.stop();

    var client = try ufsi_client.Client.connect(gpa, io, srv_ep, .{ .max_outstanding = 32 });
    defer client.closeClient();

    // Burst 8 requests
    var busy_seen = false;
    var ids: [8]?wire.OperationId = undefined;
    for (&ids) |*id| {
        id.* = client.statAsync("/f.txt") catch null;
    }
    for (ids) |id_opt| {
        if (id_opt) |id| {
            const outcome = client.conn.wait(id, .none) catch continue;
            switch (outcome) {
                .failed => |f| if (f.code == .busy) {
                    busy_seen = true;
                    try std.testing.expect(!f.accepted); // busy is reported before acceptance
                },
                .completed => |c| c.deinit(gpa),
                else => {},
            }
        }
    }
    try std.testing.expect(busy_seen);
}

test "runtime: client pending table saturation" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var path_buf: [128]u8 = undefined;
    const sock_path = try randomTempSocket(io, &path_buf);
    defer transport.local.unlink(io, sock_path);

    var fs = ramfs.RamFs.init(gpa, io, .{});
    defer fs.deinit();

    const ServerType = server_rt.Server(ramfs.RamFs);
    const srv_ep: transport.Endpoint = .{ .address = .{ .unix = sock_path }, .id = 1 };
    const srv = try ServerType.init(gpa, io, &fs, srv_ep, .{
        .workers = 1,
        .queue_capacity = 32,
        .injected_delay = std.Io.Duration.fromMilliseconds(50),
    });
    defer srv.deinit();
    try srv.start();
    defer srv.stop();

    // Tiny pending table of 2 slots
    var client = try ufsi_client.Client.connect(gpa, io, srv_ep, .{ .max_outstanding = 2 });
    defer client.closeClient();

    const id1 = try client.statAsync("/f1.txt");
    const id2 = try client.statAsync("/f2.txt");

    // Third should fail locally with TooManyOutstanding
    try std.testing.expectError(error.TooManyOutstanding, client.statAsync("/f3.txt"));

    const o1 = try client.conn.wait(id1, .none);
    switch (o1) {
        .completed => |c| c.deinit(gpa),
        else => {},
    }
    const o2 = try client.conn.wait(id2, .none);
    switch (o2) {
        .completed => |c| c.deinit(gpa),
        else => {},
    }
}

test "runtime: server shutdown notifies connected client and terminates cleanly" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var path_buf: [128]u8 = undefined;
    const sock_path = try randomTempSocket(io, &path_buf);
    defer transport.local.unlink(io, sock_path);

    var fs = ramfs.RamFs.init(gpa, io, .{});
    defer fs.deinit();

    const ServerType = server_rt.Server(ramfs.RamFs);
    const srv_ep: transport.Endpoint = .{ .address = .{ .unix = sock_path }, .id = 1 };
    const srv = try ServerType.init(gpa, io, &fs, srv_ep, .{ .workers = 2, .queue_capacity = 16 });
    defer srv.deinit();
    try srv.start();

    var client = try ufsi_client.Client.connect(gpa, io, srv_ep, .{ .max_outstanding = 16 });
    defer client.closeClient();

    // Send one request to establish peer identity
    _ = try client.stat("/check.txt", .none);

    // Stop server
    srv.stop();

    // Sleep briefly so client reader receives closing frame and disconnect
    std.Io.sleep(io, std.Io.Duration.fromMilliseconds(40), .awake) catch {};

    try std.testing.expect(client.conn.isClosed());
    try std.testing.expect(client.conn.notificationCount() >= 1);
}
