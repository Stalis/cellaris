//! Cross-Platform Dynamic Native Module Loader (`.cmod`).
//!
//! Unifies dynamic native module loading across both targets:
//!   * Bare-metal `aarch64`: loads ELF64 PIC `.cmod` directly from UFSI memory
//!     via `arch/aarch64/elf_loader.zig` (with ARMv8-A I-cache synchronization).
//!   * Hosted OS (macOS / Linux): stages `.cmod` bytes into a unique temp file
//!     and loads via `std.DynLib.open` (`dlopen`), cleaning up on unload.
//!   * Inspect-only manifest extraction works without executing module code for
//!     both ELF64 (`.cellaris.manifest`) and Mach-O 64-bit (`__DATA,__clrs_man`).
const std = @import("std");
const builtin = @import("builtin");
const pal = @import("../pal/pal.zig");
const kmod = @import("kmod_abi.zig");
pub const elf_loader = @import("../arch/aarch64/elf_loader.zig");

var next_tmp_seq: std.atomic.Value(u64) = .init(1);

fn trimTrailingNul(s: []const u8) []const u8 {
    var end = s.len;
    while (end > 0 and s[end - 1] == 0) : (end -= 1) {}
    return s[0..end];
}

/// Extracts UTF-8 TOML manifest from a Mach-O 64-bit (`MH_MAGIC_64`) section named `__clrs_man`.
fn extractMachoManifest(bytes: []const u8) ?[]const u8 {
    if (bytes.len < 32) return null;
    const magic = std.mem.readInt(u32, bytes[0..4], .little);
    if (magic != 0xfeedfacf) return null; // MH_MAGIC_64

    const ncmds = std.mem.readInt(u32, bytes[16..20], .little);
    var pos: usize = 32; // sizeof(mach_header_64)
    var i: u32 = 0;
    while (i < ncmds) : (i += 1) {
        if (pos + 8 > bytes.len) return null;
        const cmd = std.mem.readInt(u32, bytes[pos..][0..4], .little);
        const cmdsize = std.mem.readInt(u32, bytes[pos + 4 ..][0..4], .little);
        if (cmdsize < 8 or pos + cmdsize > bytes.len) return null;

        if (cmd == 0x19 and cmdsize >= 72) { // LC_SEGMENT_64
            const nsects = std.mem.readInt(u32, bytes[pos + 64 ..][0..4], .little);
            var spos: usize = pos + 72;
            var s: u32 = 0;
            while (s < nsects) : (s += 1) {
                if (spos + 80 > pos + cmdsize) break; // sizeof(section_64) == 80
                const sectname_raw = bytes[spos..][0..16];
                const sectname = trimTrailingNul(sectname_raw);
                if (std.mem.eql(u8, sectname, "__clrs_man")) {
                    const sec_size = std.mem.readInt(u64, bytes[spos + 40 ..][0..8], .little);
                    const sec_off = std.mem.readInt(u32, bytes[spos + 48 ..][0..4], .little);
                    if (sec_off <= bytes.len and sec_size <= bytes.len - sec_off) {
                        return trimTrailingNul(bytes[sec_off..][0..@intCast(sec_size)]);
                    }
                }
                spos += 80;
            }
        }
        pos += cmdsize;
    }
    return null;
}

/// Inspects a native `.cmod` binary (ELF64 or Mach-O 64-bit) for its embedded
/// UTF-8 TOML manifest without loading or executing any code.
pub fn extractNativeManifest(bytes: []const u8) ?[]const u8 {
    if (elf_loader.extractElfManifest(bytes)) |toml| return toml;
    if (extractMachoManifest(bytes)) |toml| return toml;
    return null;
}

pub const DynamicHandle = if (pal.is_hosted) struct {
    lib: std.DynLib,
    tmp_path: []u8,
    desc: *const kmod.ModuleDesc,

    pub fn load(gpa: std.mem.Allocator, io_opt: ?std.Io, bytes: []const u8) !DynamicHandle {
        const io = io_opt orelse return error.UnsupportedPlatform;
        const seq = next_tmp_seq.fetchAdd(1, .monotonic);
        const ext: []const u8 = if (comptime builtin.os.tag == .macos) "dylib" else "so";
        const tmp_path = try std.fmt.allocPrint(gpa, "/tmp/cellaris-cmod-{d}.{s}", .{ seq, ext });
        errdefer gpa.free(tmp_path);

        try std.Io.Dir.cwd().writeFile(io, .{
            .sub_path = tmp_path,
            .data = bytes,
        });
        errdefer std.Io.Dir.cwd().deleteFile(io, tmp_path) catch {};

        var lib = std.DynLib.open(tmp_path) catch return error.InvalidModule;
        errdefer lib.close();

        const entry_fn = lib.lookup(kmod.ModuleEntryFn, kmod.entry_symbol_name) orelse {
            return error.MissingEntrySymbol;
        };
        const desc = entry_fn();
        if (desc.abi_version != kmod.abi_version) return error.IncompatibleAbi;

        return .{
            .lib = lib,
            .tmp_path = tmp_path,
            .desc = desc,
        };
    }

    pub fn unload(self: *DynamicHandle, gpa: std.mem.Allocator, io_opt: ?std.Io) void {
        self.lib.close();
        if (io_opt) |io| {
            std.Io.Dir.cwd().deleteFile(io, self.tmp_path) catch {};
        }
        gpa.free(self.tmp_path);
        self.* = undefined;
    }
} else struct {
    elf_img: elf_loader.LoadedElfImage,
    desc: *const kmod.ModuleDesc,

    pub fn load(gpa: std.mem.Allocator, _: void, bytes: []const u8) !DynamicHandle {
        const img = try elf_loader.LoadedElfImage.load(gpa, bytes);
        return .{
            .elf_img = img,
            .desc = img.desc,
        };
    }

    pub fn unload(self: *DynamicHandle, gpa: std.mem.Allocator, _: void) void {
        self.elf_img.unload(gpa);
        self.* = undefined;
    }
};
