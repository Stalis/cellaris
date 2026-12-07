//! Build-time tool: embeds a validated UTF-8 TOML service manifest into a Wasm
//! binary's header as a WebAssembly Custom Section (`sec_id = 0`, name `"cellaris.manifest"`),
//! placed immediately after the 8-byte `\0asm\x01\x00\x00\x00` preamble.
//!
//! Usage: embed-manifest <in.wasm> <manifest.toml> <out.wasm>
const std = @import("std");
const manifest = @import("manifest");

fn encodeU32Leb(val: u32, out: *[5]u8) []const u8 {
    var v = val;
    var i: usize = 0;
    while (true) {
        var b: u8 = @intCast(v & 0x7f);
        v >>= 7;
        if (v != 0) b |= 0x80;
        out[i] = b;
        i += 1;
        if (v == 0) break;
    }
    return out[0..i];
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var args_it = try init.minimal.args.iterateAllocator(gpa);
    defer args_it.deinit();
    _ = args_it.next(); // argv[0]

    const in_wasm_path = args_it.next() orelse return error.InvalidArgs;
    const toml_path = args_it.next() orelse return error.InvalidArgs;
    const out_wasm_path = args_it.next() orelse return error.InvalidArgs;

    const in_bytes = try std.Io.Dir.cwd().readFileAlloc(io, in_wasm_path, gpa, .limited(16 * 1024 * 1024));
    defer gpa.free(in_bytes);

    if (in_bytes.len < 8 or !std.mem.eql(u8, in_bytes[0..8], "\x00asm\x01\x00\x00\x00")) {
        std.debug.print("embed-manifest: {s} is not a valid Wasm 1.0 binary\n", .{in_wasm_path});
        return error.BadWasm;
    }

    const toml_bytes = try std.Io.Dir.cwd().readFileAlloc(io, toml_path, gpa, .limited(256 * 1024));
    defer gpa.free(toml_bytes);

    // Validate the manifest at build time so malformed TOML fails compilation immediately.
    _ = manifest.parse(toml_bytes) catch |err| {
        std.debug.print("embed-manifest: invalid manifest {s}: {s}\n", .{ toml_path, @errorName(err) });
        return err;
    };

    const sec_name = manifest.custom_section_name;
    var name_len_buf: [5]u8 = undefined;
    const name_len = encodeU32Leb(@intCast(sec_name.len), &name_len_buf);
    const body_len: u32 = @intCast(name_len.len + sec_name.len + toml_bytes.len);
    var sec_len_buf: [5]u8 = undefined;
    const sec_len = encodeU32Leb(body_len, &sec_len_buf);

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(gpa);
    try out.ensureTotalCapacity(gpa, in_bytes.len + 1 + sec_len.len + body_len);

    // 1. 8-byte Wasm binary header
    out.appendSliceAssumeCapacity(in_bytes[0..8]);
    // 2. Custom section "cellaris.manifest" right in the binary header!
    out.appendAssumeCapacity(0x00);
    out.appendSliceAssumeCapacity(sec_len);
    out.appendSliceAssumeCapacity(name_len);
    out.appendSliceAssumeCapacity(sec_name);
    out.appendSliceAssumeCapacity(toml_bytes);
    // 3. Remaining Wasm sections
    out.appendSliceAssumeCapacity(in_bytes[8..]);

    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = out_wasm_path,
        .data = out.items,
    });
}
