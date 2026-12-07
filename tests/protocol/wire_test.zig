const std = @import("std");
const cellaris = @import("cellaris");
const wire = cellaris.wire;

test "wire header round-trip" {
    const h: wire.Header = .{
        .category = .request,
        .interface = .ufsi,
        .interface_version = 1,
        .opcode = 2,
        .operation_id = 0x1122334455667788,
        .source = 0xaabbccddeeff0011,
        .destination = 0x2233445566778899,
        .payload_len = 128,
    };
    var buf: [wire.header_len]u8 = undefined;
    wire.encodeHeader(h, &buf);

    const decoded = try wire.decodeHeader(&buf);
    try std.testing.expectEqual(h.category, decoded.category);
    try std.testing.expectEqual(h.interface, decoded.interface);
    try std.testing.expectEqual(h.interface_version, decoded.interface_version);
    try std.testing.expectEqual(h.opcode, decoded.opcode);
    try std.testing.expectEqual(h.operation_id, decoded.operation_id);
    try std.testing.expectEqual(h.source, decoded.source);
    try std.testing.expectEqual(h.destination, decoded.destination);
    try std.testing.expectEqual(h.payload_len, decoded.payload_len);
}

test "wire header rejects bad magic" {
    var buf: [wire.header_len]u8 = undefined;
    @memset(&buf, 0);
    try std.testing.expectError(error.BadMagic, wire.decodeHeader(&buf));
}

test "wire header rejects unsupported version" {
    const h: wire.Header = .{
        .category = .request,
        .interface = .ufsi,
        .interface_version = 1,
        .opcode = 1,
        .operation_id = 1,
        .source = 1,
        .destination = 2,
        .payload_len = 0,
    };
    var buf: [wire.header_len]u8 = undefined;
    wire.encodeHeader(h, &buf);
    buf[4] = 99; // corrupt version
    try std.testing.expectError(error.UnsupportedVersion, wire.decodeHeader(&buf));
}

test "wire header rejects unknown category" {
    const h: wire.Header = .{
        .category = .request,
        .interface = .ufsi,
        .interface_version = 1,
        .opcode = 1,
        .operation_id = 1,
        .source = 1,
        .destination = 2,
        .payload_len = 0,
    };
    var buf: [wire.header_len]u8 = undefined;
    wire.encodeHeader(h, &buf);
    buf[5] = 250; // invalid enum
    try std.testing.expectError(error.UnknownCategory, wire.decodeHeader(&buf));
}

test "wire header rejects oversized payload" {
    const h: wire.Header = .{
        .category = .request,
        .interface = .ufsi,
        .interface_version = 1,
        .opcode = 1,
        .operation_id = 1,
        .source = 1,
        .destination = 2,
        .payload_len = 0,
    };
    var buf: [wire.header_len]u8 = undefined;
    wire.encodeHeader(h, &buf);
    std.mem.writeInt(u32, buf[36..40], wire.max_payload_len + 1, .little);
    try std.testing.expectError(error.Oversized, wire.decodeHeader(&buf));
}

test "wire header enforces operation_id 0 only for notification" {
    var h: wire.Header = .{
        .category = .request,
        .interface = .ufsi,
        .interface_version = 1,
        .opcode = 1,
        .operation_id = 0,
        .source = 1,
        .destination = 2,
        .payload_len = 0,
    };
    var buf: [wire.header_len]u8 = undefined;
    // Request with op_id=0 -> rejected
    wire.encodeHeader(h, &buf);
    try std.testing.expectError(error.InvalidOperationId, wire.decodeHeader(&buf));

    // Notification with op_id=1 -> rejected
    h.category = .notification;
    h.operation_id = 1;
    wire.encodeHeader(h, &buf);
    try std.testing.expectError(error.InvalidOperationId, wire.decodeHeader(&buf));

    // Notification with op_id=0 -> accepted
    h.operation_id = 0;
    wire.encodeHeader(h, &buf);
    _ = try wire.decodeHeader(&buf);
}

test "wire frame read and write with partial simulation" {
    const h: wire.Header = .{
        .category = .request,
        .interface = .ufsi,
        .interface_version = 1,
        .opcode = 3,
        .operation_id = 42,
        .source = 10,
        .destination = 20,
        .payload_len = 5,
    };
    var stream_buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&stream_buf);
    try wire.writeFrame(&w, h, "hello");

    const written_bytes = w.buffered();
    try std.testing.expectEqual(wire.header_len + 5, written_bytes.len);

    var r: std.Io.Reader = .fixed(written_bytes);
    var pbuf: [wire.max_payload_len]u8 = undefined;
    const frame = try wire.readFrame(&r, &pbuf);
    try std.testing.expectEqual(h.operation_id, frame.header.operation_id);
    try std.testing.expectEqualStrings("hello", frame.payload);

    // End-of-stream at frame boundary
    try std.testing.expectError(error.EndOfStream, wire.readFrame(&r, &pbuf));

    // Truncated frame
    var truncated_r: std.Io.Reader = .fixed(written_bytes[0 .. wire.header_len + 2]);
    try std.testing.expectError(error.Truncated, wire.readFrame(&truncated_r, &pbuf));
}

test "wire failure and notification encoding" {
    const fbytes = wire.encodeFailure(.permission_denied);
    const code = try wire.decodeFailure(&fbytes);
    try std.testing.expectEqual(wire.ErrorCode.permission_denied, code);

    // Trailing bytes in failure payload are rejected
    var malformed_f: [3]u8 = undefined;
    @memcpy(malformed_f[0..2], &fbytes);
    malformed_f[2] = 0;
    try std.testing.expectError(error.Malformed, wire.decodeFailure(&malformed_f));

    const nbytes = wire.encodeNotification(.service_closing);
    const ncode = try wire.decodeNotification(&nbytes);
    try std.testing.expectEqual(wire.NotificationCode.service_closing, ncode);
}
