const std = @import("std");
const cellaris = @import("cellaris");
const ufsi = cellaris.ufsi;
const wire = cellaris.wire;

test "ufsi open request/result round-trip" {
    const req: ufsi.Request = .{
        .open = .{
            .path = "/test.txt",
            .mode = .read_write,
            .flags = .{ .create = true, .truncate = true },
        },
    };
    var buf: [256]u8 = undefined;
    const enc = try ufsi.encodeRequest(req, &buf);

    const dec = try ufsi.decodeRequest(@intFromEnum(ufsi.Opcode.open), enc);
    try std.testing.expectEqualStrings("/test.txt", dec.open.path);
    try std.testing.expectEqual(ufsi.AccessMode.read_write, dec.open.mode);
    try std.testing.expect(dec.open.flags.create);
    try std.testing.expect(dec.open.flags.truncate);

    const res: ufsi.Result = .{ .open = @enumFromInt(0x1234) };
    const enc_res = try ufsi.encodeResult(res, &buf);
    const dec_res = try ufsi.decodeResult(.open, enc_res);
    try std.testing.expectEqual(@as(ufsi.FileHandle, @enumFromInt(0x1234)), dec_res.open);
}

test "ufsi read/write request/result round-trip" {
    const handle: ufsi.FileHandle = @enumFromInt(99);
    var buf: [256]u8 = undefined;

    // Write req
    const wreq: ufsi.Request = .{ .write = .{ .handle = handle, .offset = 10, .data = "data" } };
    const enc_wreq = try ufsi.encodeRequest(wreq, &buf);
    const dec_wreq = try ufsi.decodeRequest(@intFromEnum(ufsi.Opcode.write), enc_wreq);
    try std.testing.expectEqual(handle, dec_wreq.write.handle);
    try std.testing.expectEqual(@as(u64, 10), dec_wreq.write.offset);
    try std.testing.expectEqualStrings("data", dec_wreq.write.data);

    // Read res
    const rres: ufsi.Result = .{ .read = .{ .data = "readback", .eof = true } };
    const enc_rres = try ufsi.encodeResult(rres, &buf);
    const dec_rres = try ufsi.decodeResult(.read, enc_rres);
    try std.testing.expect(dec_rres.read.eof);
    try std.testing.expectEqualStrings("readback", dec_rres.read.data);
}

test "ufsi close and stat round-trip" {
    var buf: [128]u8 = undefined;
    const creq: ufsi.Request = .{ .close = .{ .handle = @enumFromInt(7) } };
    const enc_c = try ufsi.encodeRequest(creq, &buf);
    const dec_c = try ufsi.decodeRequest(@intFromEnum(ufsi.Opcode.close), enc_c);
    try std.testing.expectEqual(@as(ufsi.FileHandle, @enumFromInt(7)), dec_c.close.handle);

    const sres: ufsi.Result = .{ .stat = .{ .exists = true, .kind = .regular, .size = 12345 } };
    const enc_s = try ufsi.encodeResult(sres, &buf);
    const dec_s = try ufsi.decodeResult(.stat, enc_s);
    try std.testing.expect(dec_s.stat.exists);
    try std.testing.expectEqual(ufsi.FileKind.regular, dec_s.stat.kind);
    try std.testing.expectEqual(@as(u64, 12345), dec_s.stat.size);
}

test "ufsi rejects invalid paths" {
    var buf: [64]u8 = undefined;
    try std.testing.expect(!ufsi.validPath(""));
    try std.testing.expect(!ufsi.validPath("/")); // root alone not a file
    try std.testing.expect(!ufsi.validPath("relative"));
    try std.testing.expect(!ufsi.validPath("/nested/path")); // flat only in v1
    try std.testing.expect(!ufsi.validPath("/has\x00null"));
    try std.testing.expect(ufsi.validPath("/good-file_1.txt"));

    // Attempt decode with bad path
    var e: wire.Encoder = .{ .buf = &buf };
    try e.int(u8, @intFromEnum(ufsi.AccessMode.read));
    try e.int(u8, 0); // flags
    try e.int(u16, 1);
    try e.bytes("/"); // illegal path
    try std.testing.expectError(error.InvalidArgument, ufsi.decodeRequest(@intFromEnum(ufsi.Opcode.open), e.written()));
}

test "ufsi rejects handle 0" {
    var buf: [32]u8 = undefined;
    var e: wire.Encoder = .{ .buf = &buf };
    try e.int(u64, 0); // handle 0 is invalid
    try std.testing.expectError(error.InvalidHandle, ufsi.decodeRequest(@intFromEnum(ufsi.Opcode.close), e.written()));
}

test "ufsi rejects unknown opcode" {
    var buf: [8]u8 = undefined;
    try std.testing.expectError(error.UnknownOperation, ufsi.decodeRequest(999, &buf));
}

test "ufsi rejects unsupported data reference kind" {
    var buf: [32]u8 = undefined;
    var e: wire.Encoder = .{ .buf = &buf };
    try e.int(u64, 1); // handle
    try e.int(u64, 0); // offset
    try e.int(u8, @intFromEnum(ufsi.DataRefKind.shared_memory)); // unsupported in v1
    try e.int(u32, 4);
    try e.bytes("test");
    try std.testing.expectError(error.UnsupportedOperation, ufsi.decodeRequest(@intFromEnum(ufsi.Opcode.write), e.written()));
}

test "ufsi rejects create or truncate on read-only mode" {
    var buf: [64]u8 = undefined;
    var e: wire.Encoder = .{ .buf = &buf };
    try e.int(u8, @intFromEnum(ufsi.AccessMode.read));
    try e.int(u8, 1); // create=true
    try e.int(u16, 6);
    try e.bytes("/f.txt");
    try std.testing.expectError(error.InvalidArgument, ufsi.decodeRequest(@intFromEnum(ufsi.Opcode.open), e.written()));
}

test "ufsi list, remove, rename request/result round-trip" {
    var buf: [512]u8 = undefined;

    // LIST request
    const lreq: ufsi.Request = .{ .list = .{ .prefix = "/app" } };
    const enc_lreq = try ufsi.encodeRequest(lreq, &buf);
    const dec_lreq = try ufsi.decodeRequest(@intFromEnum(ufsi.Opcode.list), enc_lreq);
    try std.testing.expectEqualStrings("/app", dec_lreq.list.prefix);

    // LIST result + DirList.Iterator
    var raw_entries_buf: [256]u8 = undefined;
    var re: wire.Encoder = .{ .buf = &raw_entries_buf };
    try ufsi.encodeDirEntry(&re, .{ .kind = .regular, .size = 42, .path = "/app.wasm" });
    try ufsi.encodeDirEntry(&re, .{ .kind = .regular, .size = 0, .path = "/app.cfg" });

    const lres: ufsi.Result = .{ .list = .{ .count = 2, .raw_entries = re.written() } };
    const enc_lres = try ufsi.encodeResult(lres, &buf);
    const dec_lres = try ufsi.decodeResult(.list, enc_lres);
    try std.testing.expectEqual(@as(u16, 2), dec_lres.list.count);

    var it = dec_lres.list.iterator();
    const e0 = it.next().?;
    try std.testing.expectEqual(ufsi.FileKind.regular, e0.kind);
    try std.testing.expectEqual(@as(u64, 42), e0.size);
    try std.testing.expectEqualStrings("/app.wasm", e0.path);

    const e1 = it.next().?;
    try std.testing.expectEqual(ufsi.FileKind.regular, e1.kind);
    try std.testing.expectEqual(@as(u64, 0), e1.size);
    try std.testing.expectEqualStrings("/app.cfg", e1.path);
    try std.testing.expect(it.next() == null);

    // REMOVE request/result
    const rmreq: ufsi.Request = .{ .remove = .{ .path = "/old.txt" } };
    const enc_rm = try ufsi.encodeRequest(rmreq, &buf);
    const dec_rm = try ufsi.decodeRequest(@intFromEnum(ufsi.Opcode.remove), enc_rm);
    try std.testing.expectEqualStrings("/old.txt", dec_rm.remove.path);
    const enc_rm_res = try ufsi.encodeResult(.{ .remove = {} }, &buf);
    _ = try ufsi.decodeResult(.remove, enc_rm_res);

    // RENAME request/result
    const rnreq: ufsi.Request = .{ .rename = .{ .old_path = "/a.txt", .new_path = "/b.txt" } };
    const enc_rn = try ufsi.encodeRequest(rnreq, &buf);
    const dec_rn = try ufsi.decodeRequest(@intFromEnum(ufsi.Opcode.rename), enc_rn);
    try std.testing.expectEqualStrings("/a.txt", dec_rn.rename.old_path);
    try std.testing.expectEqualStrings("/b.txt", dec_rn.rename.new_path);
    const enc_rn_res = try ufsi.encodeResult(.{ .rename = {} }, &buf);
    _ = try ufsi.decodeResult(.rename, enc_rn_res);
}

test "ufsi validPrefix checks" {
    try std.testing.expect(ufsi.validPrefix(""));
    try std.testing.expect(ufsi.validPrefix("/"));
    try std.testing.expect(ufsi.validPrefix("/app"));
    try std.testing.expect(!ufsi.validPrefix("relative"));
    try std.testing.expect(!ufsi.validPrefix("/a/b"));
    try std.testing.expect(!ufsi.validPrefix("/bad\x00"));

    var buf: [64]u8 = undefined;
    var e: wire.Encoder = .{ .buf = &buf };
    try e.int(u16, 4);
    try e.bytes("/a/b");
    try std.testing.expectError(error.InvalidArgument, ufsi.decodeRequest(@intFromEnum(ufsi.Opcode.list), e.written()));
}
