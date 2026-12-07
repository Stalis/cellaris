const std = @import("std");
const cellaris = @import("cellaris");
const build_options = @import("build_options");
const wire = cellaris.wire;
const ufsi = cellaris.ufsi;
const ramfs = cellaris.ramfs;
const exec_host = cellaris.exec_host;
const wasm = cellaris.wasm;
const wasm_mod = wasm.module;
const wasm_vm = wasm.vm;

const LocalRamFsCtx = struct {
    fs: *ramfs.RamFs,
    session: ramfs.SessionState = undefined,

    fn dispatch(ctx_ptr: *anyopaque, opcode: u16, payload: []const u8, out: []u8) wire.DispatchResult {
        const self: *LocalRamFsCtx = @ptrCast(@alignCast(ctx_ptr));
        return self.fs.handle(&self.session, opcode, payload, out);
    }
};

fn readFile(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(8 * 1024 * 1024));
}

test "wasm verifier: rejects invalid magic and version" {
    const gpa = std.testing.allocator;
    try std.testing.expectError(error.BadMagic, wasm_mod.parseAndVerify(gpa, "NOPE\x01\x00\x00\x00", .{}));
    try std.testing.expectError(error.UnsupportedVersion, wasm_mod.parseAndVerify(gpa, "\x00asm\x02\x00\x00\x00", .{}));
}

test "wasm verifier: rejects real Zig-compiled rogue WASI binary" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const rogue_bytes = try readFile(gpa, io, build_options.rogue_app_wasm_path);
    defer gpa.free(rogue_bytes);

    try std.testing.expectError(error.ForbiddenImport, wasm_mod.parseAndVerify(gpa, rogue_bytes, .{}));
}

test "wasm verifier: rejects unknown cellaris host function and mismatched signature" {
    const gpa = std.testing.allocator;

    // Hand-crafted minimal Wasm importing cellaris.raw_syscall () -> ()
    const bad_name = [_]u8{
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        // Type section: 1 type () -> ()
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
        // Import section: 1 import "cellaris"."raw_syscall" func type 0 (24 bytes = 0x18)
        0x02, 0x18, 0x01,
        0x08, 'c', 'e', 'l', 'l', 'a', 'r', 'i', 's',
        0x0b, 'r', 'a', 'w', '_', 's', 'y', 's', 'c', 'a', 'l', 'l',
        0x00, 0x00,
    };
    try std.testing.expectError(error.ForbiddenImport, wasm_mod.parseAndVerify(gpa, &bad_name, .{
        .require_exported_memory = false,
        .require_entry_export = null,
    }));

    // Hand-crafted minimal Wasm importing cellaris.cap_count with WRONG signature (i32) -> (i32)
    const bad_sig = [_]u8{
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        // Type section: 1 type (i32) -> (i32)
        0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
        // Import section: 1 import "cellaris"."cap_count" func type 0 (22 bytes = 0x16)
        0x02, 0x16, 0x01,
        0x08, 'c', 'e', 'l', 'l', 'a', 'r', 'i', 's',
        0x09, 'c', 'a', 'p', '_', 'c', 'o', 'u', 'n', 't',
        0x00, 0x00,
    };
    try std.testing.expectError(error.InvalidImportSignature, wasm_mod.parseAndVerify(gpa, &bad_sig, .{
        .require_exported_memory = false,
        .require_entry_export = null,
    }));
}

test "wasm verifier: enforces memory page quota" {
    const gpa = std.testing.allocator;
    // Memory requesting min=300 pages (> default 256)
    const huge_mem = [_]u8{
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        // Memory section: 1 memory, flag=0, min=300 (LEB128: 0xac 0x02)
        0x05, 0x04, 0x01, 0x00, 0xac, 0x02,
    };
    try std.testing.expectError(error.MemoryLimitExceeded, wasm_mod.parseAndVerify(gpa, &huge_mem, .{
        .max_memory_pages = 256,
        .require_exported_memory = false,
        .require_entry_export = null,
    }));
}

test "wasm vm: infinite loop traps with OutOfFuel" {
    const gpa = std.testing.allocator;
    // _start() -> i32 { loop { br 0 } }
    const inf_loop = [_]u8{
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        // Type section: () -> i32
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        // Function section: func 0 -> type 0
        0x03, 0x02, 0x01, 0x00,
        // Memory section: 1 page
        0x05, 0x03, 0x01, 0x00, 0x01,
        // Export section: "memory" + "_start"
        0x07, 0x13, 0x02,
        0x06, 'm', 'e', 'm', 'o', 'r', 'y', 0x02, 0x00,
        0x06, '_', 's', 't', 'a', 'r', 't', 0x00, 0x00,
        // Code section: loop (0x03 0x40), br 0 (0x0c 0x00), end (0x0b), i32.const 0, end
        0x0a, 0x0b, 0x01,
        0x09, 0x00,
        0x03, 0x40, 0x0c, 0x00, 0x0b,
        0x41, 0x00, 0x0b,
    };

    var host_env = exec_host.Host.init(gpa, .{});
    defer host_env.deinit();

    try std.testing.expectError(
        error.OutOfFuel,
        wasm.execute(gpa, &inf_loop, &host_env, .{}, .{ .fuel = 500 }),
    );
}

test "wasm vm: out-of-bounds memory access traps" {
    const gpa = std.testing.allocator;
    // _start() -> i32 { return i32.load(offset=65536) } on 1-page (65536 byte) memory
    const oob_load = [_]u8{
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00,
        0x05, 0x03, 0x01, 0x00, 0x01,
        0x07, 0x13, 0x02,
        0x06, 'm', 'e', 'm', 'o', 'r', 'y', 0x02, 0x00,
        0x06, '_', 's', 't', 'a', 'r', 't', 0x00, 0x00,
        // Code: i32.const 0, i32.load align=2 offset=65536 (0x80 0x80 0x04), end
        0x0a, 0x0b, 0x01,
        0x09, 0x00,
        0x41, 0x00,
        0x28, 0x02, 0x80, 0x80, 0x04,
        0x0b,
    };

    var host_env = exec_host.Host.init(gpa, .{});
    defer host_env.deinit();

    try std.testing.expectError(
        error.MemoryOutOfBounds,
        wasm.execute(gpa, &oob_load, &host_env, .{}, .{}),
    );
}

test "wasm guest e2e: real Zig ufsi-app.wasm runs against in-process RAMFS capability" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const wasm_bytes = try readFile(gpa, io, build_options.ufsi_app_wasm_path);
    defer gpa.free(wasm_bytes);

    var fs = ramfs.RamFs.init(gpa, io, .{});
    defer fs.deinit();

    var ctx: LocalRamFsCtx = .{ .fs = &fs };
    fs.initSession(&ctx.session);
    defer fs.deinitSession(&ctx.session);

    var local_ep = try exec_host.LocalEndpoint.init(gpa, &ctx, LocalRamFsCtx.dispatch, 32);
    defer local_ep.deinit();

    var host_env = exec_host.Host.init(gpa, .{ .log_enabled = true });
    defer host_env.deinit();

    _ = try host_env.grantCapability(.{
        .interface = ufsi.interface_id,
        .interface_version = ufsi.version,
        .target = .{ .local = &local_ep },
    });

    const res = try wasm.execute(gpa, wasm_bytes, &host_env, .{}, .{ .fuel = 5_000_000 });
    try std.testing.expectEqual(@as(i32, 0), res.exit_code);
    try std.testing.expect(res.instructions_executed > 0);

    // Verify guest actually created and wrote the file in RAMFS via UFSI protocol
    const st = fs.stat("/wasm-hello.txt");
    try std.testing.expect(st.exists);
    try std.testing.expectEqual(@as(u64, 48), st.size);

    // Verify captured logs contain expected milestones
    const logs = host_env.capturedLogs();
    try std.testing.expect(std.mem.indexOf(u8, logs, "Wasm guest completed successfully!") != null);
}

test "wasm guest security: zero ambient authority without granted UFSI capability" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const wasm_bytes = try readFile(gpa, io, build_options.ufsi_app_wasm_path);
    defer gpa.free(wasm_bytes);

    var host_env = exec_host.Host.init(gpa, .{ .log_enabled = true });
    defer host_env.deinit();

    // No capability granted! Guest must fail cleanly with exit_code=1.
    const res = try wasm.execute(gpa, wasm_bytes, &host_env, .{}, .{ .fuel = 5_000_000 });
    try std.testing.expectEqual(@as(i32, 1), res.exit_code);
    try std.testing.expect(std.mem.indexOf(u8, host_env.capturedLogs(), "No UFSI v1 capability granted!") != null);
}
