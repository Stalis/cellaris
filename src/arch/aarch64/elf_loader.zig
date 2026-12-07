//! Bare-Metal `aarch64` ELF64 PIC Module Loader (`ET_DYN`, `EM_AARCH64`).
//!
//! Loads self-contained position-independent `.cmod` native kernel modules
//! directly from UFSI memory into 4 KiB-aligned `KernelHeap` memory with:
//!   * Strict ELF64 header, program header, and section bounds validation
//!   * `PT_LOAD` segment mapping and automatic `.bss` zeroing
//!   * Relocation processing (`R_AARCH64_RELATIVE`, internal `GLOB_DAT`/`JUMP_SLOT`)
//!   * Strict rejection of unresolved external symbols (`error.UnresolvedSymbol`)
//!   * ARMv8-A I-cache / D-cache coherency (`dc cvau` + `dsb ish` + `ic ivau` + `dsb ish` + `isb`)
//!   * Inspect-only `.cellaris.manifest` extraction without executing module code
const std = @import("std");
const builtin = @import("builtin");
const elf = std.elf;
const kmod = @import("../../kernel/kmod_abi.zig");

pub const max_cmod_bytes: usize = 4 * 1024 * 1024;
pub const max_image_span: usize = 4 * 1024 * 1024;

// Canonical AArch64 ELF64 relocation types
const R_AARCH64_NONE: u32 = 0;
const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_GLOB_DAT: u32 = 1025;
const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_AARCH64_RELATIVE: u32 = 1027;

pub const LoadError = error{
    TooLarge,
    BadMagic,
    UnsupportedClass,
    UnsupportedEndian,
    UnsupportedType,
    UnsupportedArch,
    MalformedElf,
    NoLoadSegments,
    UnsupportedRelocation,
    UnresolvedSymbol,
    MissingEntrySymbol,
    IncompatibleAbi,
    UnsupportedPlatform,
    OutOfMemory,
};

pub const ValidatedInfo = struct {
    min_vaddr: u64,
    max_vaddr: u64,
    load_segments: usize,
    rela_count: usize,
    entry_vaddr: u64,
    manifest_toml: ?[]const u8,
};

fn readStruct(comptime T: type, bytes: []const u8, offset: u64) LoadError!T {
    if (offset > bytes.len or bytes.len - @as(usize, @intCast(offset)) < @sizeOf(T)) {
        return error.MalformedElf;
    }
    const off: usize = @intCast(offset);
    return std.mem.bytesToValue(T, bytes[off..][0..@sizeOf(T)]);
}

fn cStrAt(table: []const u8, off: u32) ?[]const u8 {
    if (off >= table.len) return null;
    const rest = table[off..];
    const end = std.mem.indexOfScalar(u8, rest, 0) orelse rest.len;
    return rest[0..end];
}

fn trimTrailingNul(s: []const u8) []const u8 {
    var end = s.len;
    while (end > 0 and s[end - 1] == 0) : (end -= 1) {}
    return s[0..end];
}

/// Extracts the UTF-8 TOML manifest from an ELF64 `.cellaris.manifest` section
/// without mapping or executing any code. Works on all architectures.
pub fn extractElfManifest(bytes: []const u8) ?[]const u8 {
    if (bytes.len < @sizeOf(elf.Elf64_Ehdr)) return null;
    const ehdr = readStruct(elf.Elf64_Ehdr, bytes, 0) catch return null;
    if (!std.mem.eql(u8, ehdr.e_ident[0..4], elf.MAGIC)) return null;
    if (ehdr.e_ident[elf.EI_CLASS] != elf.ELFCLASS64) return null;
    if (ehdr.e_ident[elf.EI_DATA] != elf.ELFDATA2LSB) return null;
    if (ehdr.e_shoff == 0 or ehdr.e_shnum == 0 or ehdr.e_shstrndx >= ehdr.e_shnum) return null;
    if (ehdr.e_shentsize < @sizeOf(elf.Elf64_Shdr)) return null;

    const shstr_off = ehdr.e_shoff + @as(u64, ehdr.e_shstrndx) * ehdr.e_shentsize;
    const shstr_hdr = readStruct(elf.Elf64_Shdr, bytes, shstr_off) catch return null;
    if (shstr_hdr.sh_offset > bytes.len or shstr_hdr.sh_size > bytes.len - @as(usize, @intCast(shstr_hdr.sh_offset))) {
        return null;
    }
    const shstrtab = bytes[@intCast(shstr_hdr.sh_offset)..][0..@intCast(shstr_hdr.sh_size)];

    var i: u16 = 0;
    while (i < ehdr.e_shnum) : (i += 1) {
        const sh_off = ehdr.e_shoff + @as(u64, i) * ehdr.e_shentsize;
        const sh = readStruct(elf.Elf64_Shdr, bytes, sh_off) catch return null;
        const name = cStrAt(shstrtab, sh.sh_name) orelse continue;
        if (std.mem.eql(u8, name, kmod.elf_manifest_section)) {
            if (sh.sh_offset > bytes.len or sh.sh_size > bytes.len - @as(usize, @intCast(sh.sh_offset))) {
                return null;
            }
            return trimTrailingNul(bytes[@intCast(sh.sh_offset)..][0..@intCast(sh.sh_size)]);
        }
    }
    return null;
}

/// Validates an AArch64 ELF64 PIC `.cmod` binary completely (headers, `PT_LOAD`,
/// `.dynsym` entry symbol `cellaris_module_v1`, and relocation safety) without executing it.
/// Runnable on both host tests and bare-metal `aarch64`.
pub fn validateElf64Aarch64(bytes: []const u8) LoadError!ValidatedInfo {
    if (bytes.len > max_cmod_bytes) return error.TooLarge;
    if (bytes.len < @sizeOf(elf.Elf64_Ehdr)) return error.BadMagic;

    const ehdr = try readStruct(elf.Elf64_Ehdr, bytes, 0);
    if (!std.mem.eql(u8, ehdr.e_ident[0..4], elf.MAGIC)) return error.BadMagic;
    if (ehdr.e_ident[elf.EI_CLASS] != elf.ELFCLASS64) return error.UnsupportedClass;
    if (ehdr.e_ident[elf.EI_DATA] != elf.ELFDATA2LSB) return error.UnsupportedEndian;
    if (ehdr.e_type != .DYN) return error.UnsupportedType;
    if (ehdr.e_machine != .AARCH64) return error.UnsupportedArch;
    if (ehdr.e_phoff == 0 or ehdr.e_phnum == 0 or ehdr.e_phentsize < @sizeOf(elf.Elf64.Phdr)) {
        return error.MalformedElf;
    }

    var min_vaddr: u64 = std.math.maxInt(u64);
    var max_vaddr: u64 = 0;
    var load_count: usize = 0;

    var pi: u16 = 0;
    while (pi < ehdr.e_phnum) : (pi += 1) {
        const ph = try readStruct(elf.Elf64.Phdr, bytes, ehdr.e_phoff + @as(u64, pi) * ehdr.e_phentsize);
        if (ph.type != .LOAD) continue;
        if (ph.filesz > ph.memsz) return error.MalformedElf;
        if (ph.offset > bytes.len or ph.filesz > bytes.len - @as(usize, @intCast(ph.offset))) {
            return error.MalformedElf;
        }
        const seg_end = std.math.add(u64, ph.vaddr, ph.memsz) catch return error.MalformedElf;
        if (ph.vaddr < min_vaddr) min_vaddr = ph.vaddr;
        if (seg_end > max_vaddr) max_vaddr = seg_end;
        load_count += 1;
    }
    if (load_count == 0 or max_vaddr <= min_vaddr) return error.NoLoadSegments;
    const span = max_vaddr - min_vaddr;
    if (span > max_image_span) return error.TooLarge;

    // Inspect section headers for `.dynsym` + `.dynstr` and `.rela.*`
    if (ehdr.e_shoff == 0 or ehdr.e_shnum == 0 or ehdr.e_shentsize < @sizeOf(elf.Elf64_Shdr)) {
        return error.MalformedElf;
    }

    var dynsym_sh: ?elf.Elf64_Shdr = null;
    var dynstr_bytes: []const u8 = &.{};
    var rela_count: usize = 0;

    var si: u16 = 0;
    while (si < ehdr.e_shnum) : (si += 1) {
        const sh = try readStruct(elf.Elf64_Shdr, bytes, ehdr.e_shoff + @as(u64, si) * ehdr.e_shentsize);
        if (sh.sh_type == elf.SHT_DYNSYM) {
            dynsym_sh = sh;
            if (sh.sh_link >= ehdr.e_shnum) return error.MalformedElf;
            const str_sh = try readStruct(elf.Elf64_Shdr, bytes, ehdr.e_shoff + @as(u64, sh.sh_link) * ehdr.e_shentsize);
            if (str_sh.sh_offset > bytes.len or str_sh.sh_size > bytes.len - @as(usize, @intCast(str_sh.sh_offset))) {
                return error.MalformedElf;
            }
            dynstr_bytes = bytes[@intCast(str_sh.sh_offset)..][0..@intCast(str_sh.sh_size)];
        }
    }

    const sym_sh = dynsym_sh orelse return error.MissingEntrySymbol;
    if (sym_sh.sh_entsize < @sizeOf(elf.Elf64_Sym) or
        sym_sh.sh_offset > bytes.len or
        sym_sh.sh_size > bytes.len - @as(usize, @intCast(sym_sh.sh_offset)))
    {
        return error.MalformedElf;
    }
    const sym_count: usize = @intCast(sym_sh.sh_size / sym_sh.sh_entsize);

    var entry_vaddr: ?u64 = null;
    for (0..sym_count) |idx| {
        const sym = try readStruct(elf.Elf64_Sym, bytes, sym_sh.sh_offset + @as(u64, idx) * sym_sh.sh_entsize);
        const sname = cStrAt(dynstr_bytes, sym.st_name) orelse continue;
        if (std.mem.eql(u8, sname, kmod.entry_symbol_name)) {
            if (sym.st_shndx == elf.SHN_UNDEF) return error.MissingEntrySymbol;
            if (sym.st_value < min_vaddr or sym.st_value >= max_vaddr) return error.MalformedElf;
            entry_vaddr = sym.st_value;
            break;
        }
    }
    const found_entry = entry_vaddr orelse return error.MissingEntrySymbol;

    // Validate all SHT_RELA relocations (reject unresolved externals or unsupported reloc types)
    si = 0;
    while (si < ehdr.e_shnum) : (si += 1) {
        const sh = try readStruct(elf.Elf64_Shdr, bytes, ehdr.e_shoff + @as(u64, si) * ehdr.e_shentsize);
        if (sh.sh_type != elf.SHT_RELA) continue;
        if (sh.sh_entsize < @sizeOf(elf.Elf64_Rela) or
            sh.sh_offset > bytes.len or
            sh.sh_size > bytes.len - @as(usize, @intCast(sh.sh_offset)))
        {
            return error.MalformedElf;
        }
        const n: usize = @intCast(sh.sh_size / sh.sh_entsize);
        for (0..n) |ri| {
            const rela = try readStruct(elf.Elf64_Rela, bytes, sh.sh_offset + @as(u64, ri) * sh.sh_entsize);
            const r_type: u32 = @truncate(rela.r_info);
            const r_sym: u32 = @truncate(rela.r_info >> 32);
            switch (r_type) {
                R_AARCH64_NONE => {},
                R_AARCH64_RELATIVE => {
                    if (rela.r_offset < min_vaddr or rela.r_offset + 8 > max_vaddr) return error.MalformedElf;
                },
                R_AARCH64_ABS64, R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT => {
                    if (rela.r_offset < min_vaddr or rela.r_offset + 8 > max_vaddr) return error.MalformedElf;
                    if (r_sym >= sym_count) return error.MalformedElf;
                    const sym = try readStruct(elf.Elf64_Sym, bytes, sym_sh.sh_offset + @as(u64, r_sym) * sym_sh.sh_entsize);
                    if (sym.st_shndx == elf.SHN_UNDEF) return error.UnresolvedSymbol;
                },
                else => return error.UnsupportedRelocation,
            }
            rela_count += 1;
        }
    }

    return .{
        .min_vaddr = min_vaddr,
        .max_vaddr = max_vaddr,
        .load_segments = load_count,
        .rela_count = rela_count,
        .entry_vaddr = found_entry,
        .manifest_toml = extractElfManifest(bytes),
    };
}

/// ARMv8-A cache maintenance for dynamically loaded executable code:
/// Clean D-cache to Point of Unification + Invalidate I-cache to Point of Unification.
fn syncInstructionCache(base: usize, len: usize) void {
    if (comptime builtin.cpu.arch != .aarch64 or builtin.os.tag != .freestanding) return;

    // Conservative 64-byte line stride (valid for Cortex-A57, QEMU virt, and Apple Silicon).
    const line_size: usize = 64;
    const start = std.mem.alignBackward(usize, base, line_size);
    const end = std.mem.alignForward(usize, base + len, line_size);

    var addr = start;
    while (addr < end) : (addr += line_size) {
        asm volatile ("dc cvau, %[a]"
            :
            : [a] "r" (addr),
            : .{ .memory = true });
    }
    asm volatile ("dsb ish" ::: .{ .memory = true });

    addr = start;
    while (addr < end) : (addr += line_size) {
        asm volatile ("ic ivau, %[a]"
            :
            : [a] "r" (addr),
            : .{ .memory = true });
    }
    asm volatile ("dsb ish" ::: .{ .memory = true });
    asm volatile ("isb" ::: .{ .memory = true });
}

pub const LoadedElfImage = struct {
    image: []align(4096) u8,
    desc: *const kmod.ModuleDesc,

    pub fn load(gpa: std.mem.Allocator, bytes: []const u8) LoadError!LoadedElfImage {
        if (comptime builtin.cpu.arch != .aarch64 or builtin.os.tag != .freestanding) {
            return error.UnsupportedPlatform;
        }

        const info = try validateElf64Aarch64(bytes);
        const ehdr = try readStruct(elf.Elf64_Ehdr, bytes, 0);

        const span: usize = @intCast(std.mem.alignForward(u64, info.max_vaddr - info.min_vaddr, 4096));
        const page_align = comptime std.mem.Alignment.fromByteUnits(4096);
        const image = try gpa.alignedAlloc(u8, page_align, span);
        errdefer gpa.free(image);
        @memset(image, 0);

        const base_addr: u64 = @intFromPtr(image.ptr);
        const load_bias: u64 = base_addr - info.min_vaddr;

        // 1. Copy all PT_LOAD segments
        var pi: u16 = 0;
        while (pi < ehdr.e_phnum) : (pi += 1) {
            const ph = try readStruct(elf.Elf64.Phdr, bytes, ehdr.e_phoff + @as(u64, pi) * ehdr.e_phentsize);
            if (ph.type != .LOAD) continue;
            if (ph.filesz > 0) {
                const dst_off: usize = @intCast(ph.vaddr - info.min_vaddr);
                const src_off: usize = @intCast(ph.offset);
                const sz: usize = @intCast(ph.filesz);
                @memcpy(image[dst_off..][0..sz], bytes[src_off..][0..sz]);
            }
        }

        // 2. Locate .dynsym for symbol-based relocations
        var dynsym_sh: ?elf.Elf64_Shdr = null;
        var si: u16 = 0;
        while (si < ehdr.e_shnum) : (si += 1) {
            const sh = try readStruct(elf.Elf64_Shdr, bytes, ehdr.e_shoff + @as(u64, si) * ehdr.e_shentsize);
            if (sh.sh_type == elf.SHT_DYNSYM) {
                dynsym_sh = sh;
                break;
            }
        }
        const sym_sh = dynsym_sh.?;

        // 3. Apply all SHT_RELA relocations
        si = 0;
        while (si < ehdr.e_shnum) : (si += 1) {
            const sh = try readStruct(elf.Elf64_Shdr, bytes, ehdr.e_shoff + @as(u64, si) * ehdr.e_shentsize);
            if (sh.sh_type != elf.SHT_RELA) continue;
            const n: usize = @intCast(sh.sh_size / sh.sh_entsize);
            for (0..n) |ri| {
                const rela = try readStruct(elf.Elf64_Rela, bytes, sh.sh_offset + @as(u64, ri) * sh.sh_entsize);
                const r_type: u32 = @truncate(rela.r_info);
                const r_sym: u32 = @truncate(rela.r_info >> 32);
                const target_off: usize = @intCast(rela.r_offset - info.min_vaddr);
                switch (r_type) {
                    R_AARCH64_NONE => {},
                    R_AARCH64_RELATIVE => {
                        const val: u64 = @bitCast(@as(i64, @bitCast(load_bias)) +% rela.r_addend);
                        std.mem.writeInt(u64, image[target_off..][0..8], val, .little);
                    },
                    R_AARCH64_ABS64, R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT => {
                        const sym = try readStruct(elf.Elf64_Sym, bytes, sym_sh.sh_offset + @as(u64, r_sym) * sym_sh.sh_entsize);
                        const sym_addr: i64 = @bitCast(load_bias +% sym.st_value);
                        const val: u64 = @bitCast(sym_addr +% rela.r_addend);
                        std.mem.writeInt(u64, image[target_off..][0..8], val, .little);
                    },
                    else => return error.UnsupportedRelocation,
                }
            }
        }

        // 4. Flush D-cache & invalidate I-cache before jumping into relocated code
        syncInstructionCache(@intFromPtr(image.ptr), image.len);

        // 5. Invoke `cellaris_module_v1()` entry point
        const entry_addr: usize = @intCast(load_bias + info.entry_vaddr);
        const entry_fn: kmod.ModuleEntryFn = @ptrFromInt(entry_addr);
        const desc = entry_fn();
        if (desc.abi_version != kmod.abi_version) return error.IncompatibleAbi;

        return .{
            .image = image,
            .desc = desc,
        };
    }

    pub fn unload(self: *LoadedElfImage, gpa: std.mem.Allocator) void {
        gpa.free(self.image);
        self.* = undefined;
    }
};
