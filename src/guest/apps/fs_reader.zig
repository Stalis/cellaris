//! Cellaris Manifest-Driven UFSI Reader (`fs-reader.wasm`).
//!
//! Reads a target path (configured via `svc config <name> set path /...`, default `/hello.txt`)
//! from its `"default"` UFSI port — whether bound to `ufsi://default`, a named volume
//! `ufsi://data`, or a user-space Wasm provider like `ufsi://my-fs/output`!
const std = @import("std");
const cellaris = @import("cellaris_guest");

export fn _start() callconv(.c) i32 {
    const fs = cellaris.UfsiClient.discoverPort("default") orelse {
        cellaris.logStr("fs-reader: no UFSI 'default' port bound");
        return 1;
    };

    var path_buf: [128]u8 = undefined;
    const def_path = "/hello.txt";
    @memcpy(path_buf[0..def_path.len], def_path);
    var path_len: usize = def_path.len;

    if (cellaris.UciClient.discoverPort("config")) |cfg| {
        if (cfg.whoami()) |me| {
            var kbuf: [128]u8 = undefined;
            if (std.fmt.bufPrint(&kbuf, "{s}path", .{me.scope()})) |k| {
                var vbuf: [128]u8 = undefined;
                if (cfg.get(k, &vbuf) catch null) |v| {
                    if (v.len > 0 and v.len <= path_buf.len) {
                        @memcpy(path_buf[0..v.len], v);
                        path_len = v.len;
                    }
                }
            } else |_| {}
        } else |_| {}
    }

    const path = path_buf[0..path_len];
    const st = fs.stat(path) catch |err| {
        cellaris.logFmt("fs-reader: stat {s} failed: {s}", .{ path, @errorName(err) });
        return 2;
    };
    if (!st.exists) {
        cellaris.logFmt("fs-reader: {s} not found", .{path});
        return 3;
    }

    const h = fs.open(path, .read, .{}) catch |err| {
        cellaris.logFmt("fs-reader: open {s} failed: {s}", .{ path, @errorName(err) });
        return 4;
    };
    defer fs.close(h) catch {};

    var data_buf: [1024]u8 = undefined;
    const rr = fs.readChunk(h, 0, &data_buf) catch |err| {
        cellaris.logFmt("fs-reader: read {s} failed: {s}", .{ path, @errorName(err) });
        return 5;
    };

    cellaris.logFmt("fs-reader: {s} ({d}B) => {s}", .{ path, rr.len, data_buf[0..rr.len] });

    // Confirm read-only enforcement: attempting to open for write must be rejected.
    if (fs.open("/forbidden-write.txt", .write, .{ .create = true })) |bad_h| {
        fs.close(bad_h) catch {};
        cellaris.logStr("fs-reader: ERROR write unexpectedly succeeded!");
        return 6;
    } else |err| {
        cellaris.logFmt("fs-reader: write denied as expected ({s})", .{@errorName(err)});
    }
    return 0;
}
