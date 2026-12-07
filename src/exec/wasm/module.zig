//! Layer E — WebAssembly binary parser and strict Cellaris load-time verifier.
//!
//! Enforces the Cellaris execution contract BEFORE any guest instruction can run:
//! 1. Only valid Wasm 1.0 binary modules with canonical sections are accepted.
//! 2. Imports are strictly restricted to the `"cellaris"` host module with exact
//!    Cellaris Host ABI function signatures (no WASI, no POSIX, no raw `env`, no
//!    imported host memory/tables/globals).
//! 3. Memory, table, function, and local counts are bounded by `VerifyPolicy`.
//! 4. Every function body is decoded and structurally validated (balanced
//!    blocks/ifs/loops, valid branch depths, valid indices, supported opcodes),
//!    precomputing control-flow jump targets for O(log N) branching at runtime.
const std = @import("std");
const host = @import("../host.zig");
const manifest_mod = @import("../../protocols/core/manifest.zig");

pub const wasm_magic = "\x00asm";
pub const wasm_version: u32 = 1;
pub const page_size: u32 = 65536;

pub const ValType = enum(u8) {
    i32 = 0x7f,
    i64 = 0x7e,
    f32 = 0x7d,
    f64 = 0x7c,
    funcref = 0x70,
    externref = 0x6f,

    pub fn fromByte(b: u8) ?ValType {
        return switch (b) {
            0x7f => .i32,
            0x7e => .i64,
            0x7d => .f32,
            0x7c => .f64,
            0x70 => .funcref,
            0x6f => .externref,
            else => null,
        };
    }

    pub fn isNumeric(v: ValType) bool {
        return switch (v) {
            .i32, .i64, .f32, .f64 => true,
            else => false,
        };
    }
};

pub const FuncType = struct {
    params: []ValType,
    results: []ValType,
};

pub const Limits = struct {
    min: u32,
    max: ?u32,
};

pub const HostImport = struct {
    host_fn: host.HostFn,
    type_idx: u32,
};

pub const ExportKind = enum(u8) {
    func = 0,
    table = 1,
    memory = 2,
    global = 3,
};

pub const Export = struct {
    name: []const u8,
    kind: ExportKind,
    index: u32,
};

pub const ConstExpr = union(enum) {
    i32_const: i32,
    i64_const: i64,
    f32_const: f32,
    f64_const: f64,
    global_get: u32,
    ref_null: ValType,
    ref_func: u32,
};

pub const GlobalDef = struct {
    val_type: ValType,
    mutable: bool,
    init: ConstExpr,
};

pub const TableDef = struct {
    elem_type: ValType,
    limits: Limits,
};

pub const ElemMode = enum { active, passive, declarative };

pub const ElemSegment = struct {
    mode: ElemMode,
    table_idx: u32,
    offset: ?ConstExpr,
    func_indices: []u32,
};

pub const DataMode = enum { active, passive };

pub const DataSegment = struct {
    mode: DataMode,
    mem_idx: u32,
    offset: ?ConstExpr,
    bytes: []const u8,
};

/// Precomputed jump info for a structured control block (`block`, `loop`, `if`).
pub const ControlTarget = struct {
    /// Byte offset of the block/loop/if opcode inside `FuncBody.code`.
    start_pc: u32,
    /// Byte offset immediately after the matching `else` (0 if none).
    else_pc: u32,
    /// Byte offset of the matching `end` opcode.
    end_pc: u32,
};

pub const LocalDecl = struct {
    count: u32,
    val_type: ValType,
};

pub const FuncBody = struct {
    type_idx: u32,
    locals: []LocalDecl,
    total_non_param_locals: u32,
    /// Raw bytecode bytes (terminated by the function's final `end` opcode).
    code: []const u8,
    /// Sorted by `start_pc` for O(log N) lookup during execution.
    controls: []ControlTarget,

    pub fn findControl(self: *const FuncBody, start_pc: u32) ?ControlTarget {
        var lo: usize = 0;
        var hi: usize = self.controls.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const c = self.controls[mid];
            if (c.start_pc == start_pc) return c;
            if (c.start_pc < start_pc) lo = mid + 1 else hi = mid;
        }
        return null;
    }
};

pub const VerifyPolicy = struct {
    max_memory_pages: u32 = 256, // 16 MiB
    max_table_elements: u32 = 4096,
    max_functions: u32 = 2048,
    max_globals: u32 = 1024,
    max_locals_per_func: u32 = 4096,
    require_exported_memory: bool = true,
    require_entry_export: ?[]const u8 = "_start",
};

pub const ParseError = error{
    OutOfMemory,
    BadMagic,
    UnsupportedVersion,
    MalformedBinary,
    UnexpectedEof,
    SectionOutOfOrder,
    ForbiddenImport,
    InvalidImportSignature,
    MemoryLimitExceeded,
    TableLimitExceeded,
    FunctionLimitExceeded,
    GlobalLimitExceeded,
    LocalLimitExceeded,
    MissingExportedMemory,
    MissingEntryPoint,
    InvalidEntrySignature,
    InvalidIndex,
    InvalidOpcode,
    UnbalancedControlFlow,
    InvalidConstExpr,
    MultipleMemoriesUnsupported,
    CodeCountMismatch,
};

pub const ExpectedSig = struct {
    params: []const ValType,
    results: []const ValType,
};

/// Canonical Wasm signatures for every allowed `"cellaris"` host import.
pub fn expectedHostSig(f: host.HostFn) ExpectedSig {
    return switch (f) {
        .cap_count => .{ .params = &.{}, .results = &.{.i32} },
        .cap_info => .{ .params = &.{ .i32, .i32 }, .results = &.{.i32} },
        .cap_port => .{ .params = &.{ .i32, .i32, .i32 }, .results = &.{.i32} },
        .submit => .{ .params = &.{ .i32, .i32, .i32, .i32, .i32 }, .results = &.{.i32} },
        .poll => .{ .params = &.{ .i32, .i64 }, .results = &.{.i32} },
        .wait => .{ .params = &.{ .i32, .i64, .i64, .i32, .i32, .i32 }, .results = &.{.i32} },
        .wait_any => .{ .params = &.{ .i32, .i64, .i32 }, .results = &.{.i32} },
        .abandon => .{ .params = &.{ .i32, .i64 }, .results = &.{.i32} },
        .log => .{ .params = &.{ .i32, .i32 }, .results = &.{.i32} },
    };
}

pub const Module = struct {
    arena: std.heap.ArenaAllocator,
    types: []FuncType = &.{},
    imports: []HostImport = &.{},
    func_type_indices: []u32 = &.{},
    tables: []TableDef = &.{},
    memory: ?Limits = null,
    globals: []GlobalDef = &.{},
    exports: []Export = &.{},
    start_func: ?u32 = null,
    elements: []ElemSegment = &.{},
    functions: []FuncBody = &.{},
    data_segments: []DataSegment = &.{},
    /// Optional embedded UTF-8 TOML manifest from Wasm custom section `"cellaris.manifest"`.
    manifest_toml: ?[]const u8 = null,
    /// Backing copy of the raw wasm binary so slices inside Module stay valid.
    raw_bytes: []u8 = &.{},

    pub fn deinit(self: *Module) void {
        self.arena.deinit();
        self.* = undefined;
    }

    pub fn totalFuncCount(self: *const Module) u32 {
        return @intCast(self.imports.len + self.functions.len);
    }

    pub fn funcType(self: *const Module, func_idx: u32) ?FuncType {
        if (func_idx < self.imports.len) {
            return self.types[self.imports[func_idx].type_idx];
        }
        const local_idx = func_idx - @as(u32, @intCast(self.imports.len));
        if (local_idx >= self.functions.len) return null;
        return self.types[self.functions[local_idx].type_idx];
    }

    pub fn findExport(self: *const Module, name: []const u8, kind: ExportKind) ?u32 {
        for (self.exports) |e| {
            if (e.kind == kind and std.mem.eql(u8, e.name, name)) return e.index;
        }
        return null;
    }
};

/// Parses and strictly verifies a WebAssembly binary against `policy`.
pub fn parseAndVerify(gpa: std.mem.Allocator, bytes: []const u8, policy: VerifyPolicy) ParseError!Module {
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();

    const raw_copy = try a.dupe(u8, bytes);
    var r = Reader{ .bytes = raw_copy };

    const magic = r.take(4) catch return error.BadMagic;
    if (!std.mem.eql(u8, magic, wasm_magic)) return error.BadMagic;
    const version = r.readU32Le() catch return error.UnsupportedVersion;
    if (version != wasm_version) return error.UnsupportedVersion;

    var mod: Module = .{
        .arena = undefined,
        .raw_bytes = raw_copy,
    };

    var types: std.ArrayListUnmanaged(FuncType) = .empty;
    var imports: std.ArrayListUnmanaged(HostImport) = .empty;
    var func_types: std.ArrayListUnmanaged(u32) = .empty;
    var tables: std.ArrayListUnmanaged(TableDef) = .empty;
    var globals: std.ArrayListUnmanaged(GlobalDef) = .empty;
    var exports: std.ArrayListUnmanaged(Export) = .empty;
    var elements: std.ArrayListUnmanaged(ElemSegment) = .empty;
    var functions: std.ArrayListUnmanaged(FuncBody) = .empty;
    var data_segments: std.ArrayListUnmanaged(DataSegment) = .empty;
    var data_count: ?u32 = null;

    var last_order: u8 = 0;

    while (r.pos < r.bytes.len) {
        const sec_id = try r.readByte();
        const sec_len = try r.readU32Leb();
        const sec_bytes = try r.take(sec_len);
        var sr = Reader{ .bytes = sec_bytes };

        if (sec_id == 0) {
            // Custom section — extract `"cellaris.manifest"` if present; ignore others.
            const sec_name = sr.readName() catch continue;
            if (std.mem.eql(u8, sec_name, manifest_mod.custom_section_name)) {
                mod.manifest_toml = sr.bytes[sr.pos..];
            }
            continue;
        }

        const order = sectionOrder(sec_id) orelse return error.MalformedBinary;
        if (order <= last_order) return error.SectionOutOfOrder;
        last_order = order;

        switch (sec_id) {
            1 => { // Type section
                const count = try sr.readU32Leb();
                try types.ensureTotalCapacity(a, count);
                var i: u32 = 0;
                while (i < count) : (i += 1) {
                    const tag = try sr.readByte();
                    if (tag != 0x60) return error.MalformedBinary;
                    const p_count = try sr.readU32Leb();
                    const params = try a.alloc(ValType, p_count);
                    for (params) |*p| {
                        p.* = ValType.fromByte(try sr.readByte()) orelse return error.MalformedBinary;
                    }
                    const r_count = try sr.readU32Leb();
                    const results = try a.alloc(ValType, r_count);
                    for (results) |*res| {
                        res.* = ValType.fromByte(try sr.readByte()) orelse return error.MalformedBinary;
                    }
                    types.appendAssumeCapacity(.{ .params = params, .results = results });
                }
            },
            2 => { // Import section — STRICT CELLARIS-ONLY ENFORCEMENT
                const count = try sr.readU32Leb();
                try imports.ensureTotalCapacity(a, count);
                var i: u32 = 0;
                while (i < count) : (i += 1) {
                    const mod_name = try sr.readName();
                    const field_name = try sr.readName();
                    const kind = try sr.readByte();

                    // Disallow importing memory, tables, globals, or any non-"cellaris" module!
                    if (kind != 0x00) return error.ForbiddenImport;
                    if (!std.mem.eql(u8, mod_name, host.host_module_name)) return error.ForbiddenImport;

                    const host_fn = host.HostFn.fromName(field_name) orelse return error.ForbiddenImport;
                    const type_idx = try sr.readU32Leb();
                    if (type_idx >= types.items.len) return error.InvalidIndex;

                    const actual = types.items[type_idx];
                    const expected = expectedHostSig(host_fn);
                    if (!std.mem.eql(ValType, actual.params, expected.params) or
                        !std.mem.eql(ValType, actual.results, expected.results))
                    {
                        return error.InvalidImportSignature;
                    }
                    imports.appendAssumeCapacity(.{ .host_fn = host_fn, .type_idx = type_idx });
                }
            },
            3 => { // Function section
                const count = try sr.readU32Leb();
                if (imports.items.len + count > policy.max_functions) return error.FunctionLimitExceeded;
                try func_types.ensureTotalCapacity(a, count);
                var i: u32 = 0;
                while (i < count) : (i += 1) {
                    const type_idx = try sr.readU32Leb();
                    if (type_idx >= types.items.len) return error.InvalidIndex;
                    func_types.appendAssumeCapacity(type_idx);
                }
            },
            4 => { // Table section
                const count = try sr.readU32Leb();
                try tables.ensureTotalCapacity(a, count);
                var i: u32 = 0;
                while (i < count) : (i += 1) {
                    const elem_type = ValType.fromByte(try sr.readByte()) orelse return error.MalformedBinary;
                    if (elem_type != .funcref and elem_type != .externref) return error.MalformedBinary;
                    const lim = try sr.readLimits();
                    if (lim.min > policy.max_table_elements) return error.TableLimitExceeded;
                    tables.appendAssumeCapacity(.{ .elem_type = elem_type, .limits = lim });
                }
            },
            5 => { // Memory section
                const count = try sr.readU32Leb();
                if (count > 1) return error.MultipleMemoriesUnsupported;
                if (count == 1) {
                    const lim = try sr.readLimits();
                    if (lim.min > policy.max_memory_pages) return error.MemoryLimitExceeded;
                    mod.memory = lim;
                }
            },
            6 => { // Global section
                const count = try sr.readU32Leb();
                if (count > policy.max_globals) return error.GlobalLimitExceeded;
                try globals.ensureTotalCapacity(a, count);
                var i: u32 = 0;
                while (i < count) : (i += 1) {
                    const vt = ValType.fromByte(try sr.readByte()) orelse return error.MalformedBinary;
                    const mut_byte = try sr.readByte();
                    if (mut_byte > 1) return error.MalformedBinary;
                    const init_expr = try sr.readConstExpr();
                    globals.appendAssumeCapacity(.{
                        .val_type = vt,
                        .mutable = mut_byte == 1,
                        .init = init_expr,
                    });
                }
            },
            7 => { // Export section
                const count = try sr.readU32Leb();
                try exports.ensureTotalCapacity(a, count);
                var i: u32 = 0;
                while (i < count) : (i += 1) {
                    const name = try sr.readName();
                    const kind_byte = try sr.readByte();
                    const kind = std.enums.fromInt(ExportKind, kind_byte) orelse return error.MalformedBinary;
                    const idx = try sr.readU32Leb();
                    switch (kind) {
                        .func => if (idx >= imports.items.len + func_types.items.len) return error.InvalidIndex,
                        .table => if (idx >= tables.items.len) return error.InvalidIndex,
                        .memory => if (idx != 0 or mod.memory == null) return error.InvalidIndex,
                        .global => if (idx >= globals.items.len) return error.InvalidIndex,
                    }
                    exports.appendAssumeCapacity(.{ .name = name, .kind = kind, .index = idx });
                }
            },
            8 => { // Start section
                const idx = try sr.readU32Leb();
                const total_funcs = imports.items.len + func_types.items.len;
                if (idx >= total_funcs) return error.InvalidIndex;
                const tidx = if (idx < imports.items.len) imports.items[idx].type_idx else func_types.items[idx - imports.items.len];
                const ft = types.items[tidx];
                if (ft.params.len != 0 or ft.results.len != 0) return error.InvalidEntrySignature;
                mod.start_func = idx;
            },
            9 => { // Element section
                const count = try sr.readU32Leb();
                try elements.ensureTotalCapacity(a, count);
                const total_funcs: u32 = @intCast(imports.items.len + func_types.items.len);
                var i: u32 = 0;
                while (i < count) : (i += 1) {
                    const flags = try sr.readU32Leb();
                    var mode: ElemMode = .active;
                    var table_idx: u32 = 0;
                    var offset: ?ConstExpr = null;

                    switch (flags) {
                        0 => {
                            offset = try sr.readConstExpr();
                            const n = try sr.readU32Leb();
                            const indices = try a.alloc(u32, n);
                            for (indices) |*fi| {
                                fi.* = try sr.readU32Leb();
                                if (fi.* >= total_funcs) return error.InvalidIndex;
                            }
                            elements.appendAssumeCapacity(.{ .mode = .active, .table_idx = 0, .offset = offset, .func_indices = indices });
                        },
                        1, 3 => {
                            mode = if (flags == 1) .passive else .declarative;
                            const elem_kind = try sr.readByte();
                            if (elem_kind != 0x00) return error.MalformedBinary;
                            const n = try sr.readU32Leb();
                            const indices = try a.alloc(u32, n);
                            for (indices) |*fi| {
                                fi.* = try sr.readU32Leb();
                                if (fi.* >= total_funcs) return error.InvalidIndex;
                            }
                            elements.appendAssumeCapacity(.{ .mode = mode, .table_idx = 0, .offset = null, .func_indices = indices });
                        },
                        2 => {
                            table_idx = try sr.readU32Leb();
                            if (table_idx >= tables.items.len) return error.InvalidIndex;
                            offset = try sr.readConstExpr();
                            const elem_kind = try sr.readByte();
                            if (elem_kind != 0x00) return error.MalformedBinary;
                            const n = try sr.readU32Leb();
                            const indices = try a.alloc(u32, n);
                            for (indices) |*fi| {
                                fi.* = try sr.readU32Leb();
                                if (fi.* >= total_funcs) return error.InvalidIndex;
                            }
                            elements.appendAssumeCapacity(.{ .mode = .active, .table_idx = table_idx, .offset = offset, .func_indices = indices });
                        },
                        4, 5, 6, 7 => {
                            if (flags == 6) {
                                table_idx = try sr.readU32Leb();
                                if (table_idx >= tables.items.len) return error.InvalidIndex;
                            }
                            if (flags == 4 or flags == 6) {
                                offset = try sr.readConstExpr();
                                mode = .active;
                            } else {
                                mode = if (flags == 5) .passive else .declarative;
                            }
                            if (flags != 4) {
                                _ = ValType.fromByte(try sr.readByte()) orelse return error.MalformedBinary;
                            }
                            const n = try sr.readU32Leb();
                            const indices = try a.alloc(u32, n);
                            for (indices) |*fi| {
                                const ce = try sr.readConstExpr();
                                fi.* = switch (ce) {
                                    .ref_func => |idx| idx,
                                    .ref_null => std.math.maxInt(u32),
                                    else => return error.InvalidConstExpr,
                                };
                                if (fi.* != std.math.maxInt(u32) and fi.* >= total_funcs) return error.InvalidIndex;
                            }
                            elements.appendAssumeCapacity(.{ .mode = mode, .table_idx = table_idx, .offset = offset, .func_indices = indices });
                        },
                        else => return error.MalformedBinary,
                    }
                }
            },
            12 => { // DataCount section
                data_count = try sr.readU32Leb();
            },
            10 => { // Code section
                const count = try sr.readU32Leb();
                if (count != func_types.items.len) return error.CodeCountMismatch;
                try functions.ensureTotalCapacity(a, count);

                const total_funcs: u32 = @intCast(imports.items.len + func_types.items.len);
                var i: u32 = 0;
                while (i < count) : (i += 1) {
                    const body_size = try sr.readU32Leb();
                    const body_bytes = try sr.take(body_size);
                    var br = Reader{ .bytes = body_bytes };

                    const local_group_count = try br.readU32Leb();
                    const locals = try a.alloc(LocalDecl, local_group_count);
                    var total_locals: u32 = 0;
                    for (locals) |*lg| {
                        const c = try br.readU32Leb();
                        const vt = ValType.fromByte(try br.readByte()) orelse return error.MalformedBinary;
                        if (!vt.isNumeric() and vt != .funcref and vt != .externref) return error.MalformedBinary;
                        total_locals = std.math.add(u32, total_locals, c) catch return error.LocalLimitExceeded;
                        if (total_locals > policy.max_locals_per_func) return error.LocalLimitExceeded;
                        lg.* = .{ .count = c, .val_type = vt };
                    }

                    const code_slice = br.bytes[br.pos..];
                    const tidx = func_types.items[i];
                    const param_count: u32 = @intCast(types.items[tidx].params.len);
                    const controls = try verifyAndScanCode(a, code_slice, .{
                        .num_types = @intCast(types.items.len),
                        .num_funcs = total_funcs,
                        .num_tables = @intCast(tables.items.len),
                        .has_memory = mod.memory != null,
                        .num_globals = @intCast(globals.items.len),
                        .num_locals = param_count + total_locals,
                        .num_data = data_count,
                        .num_elems = @intCast(elements.items.len),
                    });

                    functions.appendAssumeCapacity(.{
                        .type_idx = tidx,
                        .locals = locals,
                        .total_non_param_locals = total_locals,
                        .code = code_slice,
                        .controls = controls,
                    });
                }
            },
            11 => { // Data section
                const count = try sr.readU32Leb();
                if (data_count) |dc| {
                    if (dc != count) return error.MalformedBinary;
                }
                try data_segments.ensureTotalCapacity(a, count);
                var i: u32 = 0;
                while (i < count) : (i += 1) {
                    const flags = try sr.readU32Leb();
                    switch (flags) {
                        0 => {
                            if (mod.memory == null) return error.InvalidIndex;
                            const off = try sr.readConstExpr();
                            const len = try sr.readU32Leb();
                            const data = try sr.take(len);
                            data_segments.appendAssumeCapacity(.{ .mode = .active, .mem_idx = 0, .offset = off, .bytes = data });
                        },
                        1 => {
                            const len = try sr.readU32Leb();
                            const data = try sr.take(len);
                            data_segments.appendAssumeCapacity(.{ .mode = .passive, .mem_idx = 0, .offset = null, .bytes = data });
                        },
                        2 => {
                            const mem_idx = try sr.readU32Leb();
                            if (mem_idx != 0 or mod.memory == null) return error.InvalidIndex;
                            const off = try sr.readConstExpr();
                            const len = try sr.readU32Leb();
                            const data = try sr.take(len);
                            data_segments.appendAssumeCapacity(.{ .mode = .active, .mem_idx = mem_idx, .offset = off, .bytes = data });
                        },
                        else => return error.MalformedBinary,
                    }
                }
            },
            else => return error.MalformedBinary,
        }

        if (sr.pos != sr.bytes.len) return error.MalformedBinary;
    }

    if (func_types.items.len != functions.items.len) return error.CodeCountMismatch;

    mod.types = types.items;
    mod.imports = imports.items;
    mod.func_type_indices = func_types.items;
    mod.tables = tables.items;
    mod.globals = globals.items;
    mod.exports = exports.items;
    mod.elements = elements.items;
    mod.functions = functions.items;
    mod.data_segments = data_segments.items;

    // Enforce Cellaris module-level policies
    if (policy.require_exported_memory) {
        if (mod.findExport("memory", .memory) == null) return error.MissingExportedMemory;
    }
    if (policy.require_entry_export) |entry_name| {
        const entry_idx = mod.findExport(entry_name, .func) orelse return error.MissingEntryPoint;
        const ft = mod.funcType(entry_idx) orelse return error.InvalidIndex;
        if (ft.params.len != 0 or ft.results.len > 1 or (ft.results.len == 1 and ft.results[0] != .i32)) {
            return error.InvalidEntrySignature;
        }
    }

    mod.arena = arena;
    return mod;
}

fn sectionOrder(sec_id: u8) ?u8 {
    return switch (sec_id) {
        1 => 1, // Type
        2 => 2, // Import
        3 => 3, // Function
        4 => 4, // Table
        5 => 5, // Memory
        6 => 6, // Global
        7 => 7, // Export
        8 => 8, // Start
        9 => 9, // Element
        12 => 10, // DataCount (comes BEFORE Code!)
        10 => 11, // Code
        11 => 12, // Data
        else => null,
    };
}

const VerifyContext = struct {
    num_types: u32,
    num_funcs: u32,
    num_tables: u32,
    has_memory: bool,
    num_globals: u32,
    num_locals: u32,
    num_data: ?u32,
    num_elems: u32,
};

const OpenBlock = struct {
    is_if: bool,
    control_idx: usize,
};

/// Single-pass structural bytecode verifier and control-flow jump builder.
fn verifyAndScanCode(a: std.mem.Allocator, code: []const u8, ctx: VerifyContext) ParseError![]ControlTarget {
    var r = Reader{ .bytes = code };
    var controls: std.ArrayListUnmanaged(ControlTarget) = .empty;
    var stack: std.ArrayListUnmanaged(OpenBlock) = .empty;

    // Push implicit function-level block (depth 0 = function end).
    var depth: usize = 0;

    while (r.pos < r.bytes.len) {
        const op_pc: u32 = @intCast(r.pos);
        const op = try r.readByte();
        switch (op) {
            0x00, 0x01 => {}, // unreachable, nop
            0x02, 0x03, 0x04 => { // block, loop, if
                _ = try readBlockType(&r, ctx.num_types);
                const idx = controls.items.len;
                try controls.append(a, .{ .start_pc = op_pc, .else_pc = 0, .end_pc = 0 });
                try stack.append(a, .{ .is_if = (op == 0x04), .control_idx = idx });
                depth += 1;
            },
            0x05 => { // else
                if (stack.items.len == 0) return error.UnbalancedControlFlow;
                const top = &stack.items[stack.items.len - 1];
                if (!top.is_if) return error.UnbalancedControlFlow;
                if (controls.items[top.control_idx].else_pc != 0) return error.UnbalancedControlFlow;
                controls.items[top.control_idx].else_pc = @intCast(r.pos);
            },
            0x0b => { // end
                if (stack.items.len == 0) {
                    // Must be the final byte of the function body.
                    if (r.pos != r.bytes.len) return error.UnbalancedControlFlow;
                    return controls.items;
                }
                const top = stack.pop().?;
                controls.items[top.control_idx].end_pc = op_pc;
                depth -= 1;
            },
            0x0c, 0x0d => { // br, br_if
                const label = try r.readU32Leb();
                if (label > depth) return error.UnbalancedControlFlow;
            },
            0x0e => { // br_table
                const n = try r.readU32Leb();
                var i: u32 = 0;
                while (i < n) : (i += 1) {
                    const label = try r.readU32Leb();
                    if (label > depth) return error.UnbalancedControlFlow;
                }
                const def_label = try r.readU32Leb();
                if (def_label > depth) return error.UnbalancedControlFlow;
            },
            0x0f => {}, // return
            0x10 => { // call
                const fidx = try r.readU32Leb();
                if (fidx >= ctx.num_funcs) return error.InvalidIndex;
            },
            0x11 => { // call_indirect
                const tidx = try r.readU32Leb();
                const tab_idx = try r.readU32Leb();
                if (tidx >= ctx.num_types or tab_idx >= ctx.num_tables) return error.InvalidIndex;
            },
            0x1a, 0x1b => {}, // drop, select
            0x1c => { // typed select
                const n = try r.readU32Leb();
                if (n != 1) return error.MalformedBinary;
                _ = ValType.fromByte(try r.readByte()) orelse return error.MalformedBinary;
            },
            0x20, 0x21, 0x22 => { // local.get, local.set, local.tee
                const idx = try r.readU32Leb();
                if (idx >= ctx.num_locals) return error.InvalidIndex;
            },
            0x23, 0x24 => { // global.get, global.set
                const idx = try r.readU32Leb();
                if (idx >= ctx.num_globals) return error.InvalidIndex;
            },
            0x25, 0x26 => { // table.get, table.set
                const idx = try r.readU32Leb();
                if (idx >= ctx.num_tables) return error.InvalidIndex;
            },
            0x28...0x3e => { // memory loads and stores
                if (!ctx.has_memory) return error.InvalidIndex;
                _ = try r.readU32Leb(); // align
                _ = try r.readU32Leb(); // offset
            },
            0x3f, 0x40 => { // memory.size, memory.grow
                if (!ctx.has_memory) return error.InvalidIndex;
                const mem_idx = try r.readByte();
                if (mem_idx != 0) return error.InvalidIndex;
            },
            0x41 => { // i32.const
                _ = try r.readI32Leb();
            },
            0x42 => { // i64.const
                _ = try r.readI64Leb();
            },
            0x43 => { // f32.const
                _ = try r.take(4);
            },
            0x44 => { // f64.const
                _ = try r.take(8);
            },
            0x45...0xc4 => {}, // numeric & sign-extension instructions (no immediates)
            0xd0 => { // ref.null
                _ = ValType.fromByte(try r.readByte()) orelse return error.MalformedBinary;
            },
            0xd1 => {}, // ref.is_null
            0xd2 => { // ref.func
                const fidx = try r.readU32Leb();
                if (fidx >= ctx.num_funcs) return error.InvalidIndex;
            },
            0xfc => { // saturating trunc & bulk memory/table ops
                const sub = try r.readU32Leb();
                switch (sub) {
                    0...7 => {}, // i32/i64.trunc_sat_f32/f64_s/u
                    8 => { // memory.init
                        if (!ctx.has_memory) return error.InvalidIndex;
                        const didx = try r.readU32Leb();
                        const midx = try r.readByte();
                        if (midx != 0) return error.InvalidIndex;
                        if (ctx.num_data) |nd| if (didx >= nd) return error.InvalidIndex;
                    },
                    9 => { // data.drop
                        const didx = try r.readU32Leb();
                        if (ctx.num_data) |nd| if (didx >= nd) return error.InvalidIndex;
                    },
                    10 => { // memory.copy
                        if (!ctx.has_memory) return error.InvalidIndex;
                        const dst = try r.readByte();
                        const src = try r.readByte();
                        if (dst != 0 or src != 0) return error.InvalidIndex;
                    },
                    11 => { // memory.fill
                        if (!ctx.has_memory) return error.InvalidIndex;
                        const midx = try r.readByte();
                        if (midx != 0) return error.InvalidIndex;
                    },
                    12 => { // table.init
                        const eidx = try r.readU32Leb();
                        const tidx = try r.readU32Leb();
                        if (eidx >= ctx.num_elems or tidx >= ctx.num_tables) return error.InvalidIndex;
                    },
                    13 => { // elem.drop
                        const eidx = try r.readU32Leb();
                        if (eidx >= ctx.num_elems) return error.InvalidIndex;
                    },
                    14 => { // table.copy
                        const dst = try r.readU32Leb();
                        const src = try r.readU32Leb();
                        if (dst >= ctx.num_tables or src >= ctx.num_tables) return error.InvalidIndex;
                    },
                    15, 16, 17 => { // table.grow, table.size, table.fill
                        const tidx = try r.readU32Leb();
                        if (tidx >= ctx.num_tables) return error.InvalidIndex;
                    },
                    else => return error.InvalidOpcode,
                }
            },
            else => return error.InvalidOpcode,
        }
    }

    // Reached EOF without closing function-level `end`
    return error.UnbalancedControlFlow;
}

pub const BlockType = union(enum) {
    empty,
    val: ValType,
    type_idx: u32,
};

pub fn readBlockType(r: *Reader, num_types: u32) ParseError!BlockType {
    if (r.pos >= r.bytes.len) return error.UnexpectedEof;
    const peek = r.bytes[r.pos];
    if (peek == 0x40) {
        r.pos += 1;
        return .empty;
    }
    if (ValType.fromByte(peek)) |vt| {
        r.pos += 1;
        return .{ .val = vt };
    }
    const idx = try r.readI64Leb();
    if (idx < 0 or idx >= num_types) return error.InvalidIndex;
    return .{ .type_idx = @intCast(idx) };
}

pub const Reader = struct {
    bytes: []const u8,
    pos: usize = 0,

    pub fn readByte(self: *Reader) ParseError!u8 {
        if (self.pos >= self.bytes.len) return error.UnexpectedEof;
        defer self.pos += 1;
        return self.bytes[self.pos];
    }

    pub fn take(self: *Reader, n: usize) ParseError![]const u8 {
        if (self.bytes.len - self.pos < n) return error.UnexpectedEof;
        defer self.pos += n;
        return self.bytes[self.pos..][0..n];
    }

    pub fn readU32Le(self: *Reader) ParseError!u32 {
        const s = try self.take(4);
        return std.mem.readInt(u32, s[0..4], .little);
    }

    pub fn readU32Leb(self: *Reader) ParseError!u32 {
        var result: u32 = 0;
        var shift: u6 = 0;
        while (true) {
            const b = try self.readByte();
            if (shift == 28 and (b & 0xf0) != 0) return error.MalformedBinary;
            result |= @as(u32, b & 0x7f) << @intCast(shift);
            if ((b & 0x80) == 0) return result;
            shift += 7;
            if (shift > 28) return error.MalformedBinary;
        }
    }

    pub fn readI32Leb(self: *Reader) ParseError!i32 {
        var result: u32 = 0;
        var shift: u6 = 0;
        var b: u8 = 0;
        while (true) {
            b = try self.readByte();
            if (shift < 28) {
                result |= @as(u32, b & 0x7f) << @intCast(shift);
            } else {
                // 5th byte: bits 4..6 must match sign bit (bit 3)
                const sign_ext = if ((b & 0x08) != 0) @as(u8, 0x70) else @as(u8, 0x00);
                if ((b & 0x80) != 0 or (b & 0x70) != sign_ext) return error.MalformedBinary;
                result |= @as(u32, b & 0x0f) << 28;
                return @bitCast(result);
            }
            shift += 7;
            if ((b & 0x80) == 0) break;
        }
        if (shift < 32 and (b & 0x40) != 0) {
            result |= (~@as(u32, 0)) << @intCast(shift);
        }
        return @bitCast(result);
    }

    pub fn readI64Leb(self: *Reader) ParseError!i64 {
        var result: u64 = 0;
        var shift: u7 = 0;
        var b: u8 = 0;
        while (true) {
            b = try self.readByte();
            if (shift < 63) {
                result |= @as(u64, b & 0x7f) << @intCast(shift);
            } else {
                const sign_ext = if ((b & 0x01) != 0) @as(u8, 0x7e) else @as(u8, 0x00);
                if ((b & 0x80) != 0 or (b & 0x7e) != sign_ext) return error.MalformedBinary;
                result |= @as(u64, b & 0x01) << 63;
                return @bitCast(result);
            }
            shift += 7;
            if ((b & 0x80) == 0) break;
        }
        if (shift < 64 and (b & 0x40) != 0) {
            result |= (~@as(u64, 0)) << @intCast(shift);
        }
        return @bitCast(result);
    }

    pub fn readName(self: *Reader) ParseError![]const u8 {
        const len = try self.readU32Leb();
        const bytes = try self.take(len);
        if (!std.unicode.utf8ValidateSlice(bytes)) return error.MalformedBinary;
        return bytes;
    }

    pub fn readLimits(self: *Reader) ParseError!Limits {
        const flag = try self.readByte();
        const min = try self.readU32Leb();
        return switch (flag) {
            0x00 => .{ .min = min, .max = null },
            0x01 => blk: {
                const max = try self.readU32Leb();
                if (max < min) return error.MalformedBinary;
                break :blk .{ .min = min, .max = max };
            },
            else => error.MalformedBinary,
        };
    }

    pub fn readConstExpr(self: *Reader) ParseError!ConstExpr {
        const op = try self.readByte();
        const expr: ConstExpr = switch (op) {
            0x41 => .{ .i32_const = try self.readI32Leb() },
            0x42 => .{ .i64_const = try self.readI64Leb() },
            0x43 => .{ .f32_const = @bitCast(try self.readU32Le()) },
            0x44 => blk: {
                const s = try self.take(8);
                break :blk .{ .f64_const = @bitCast(std.mem.readInt(u64, s[0..8], .little)) };
            },
            0x23 => .{ .global_get = try self.readU32Leb() },
            0xd0 => .{ .ref_null = ValType.fromByte(try self.readByte()) orelse return error.InvalidConstExpr },
            0xd2 => .{ .ref_func = try self.readU32Leb() },
            else => return error.InvalidConstExpr,
        };
        const end_op = try self.readByte();
        if (end_op != 0x0b) return error.InvalidConstExpr;
        return expr;
    }
};

/// Fast, zero-allocation scan of a Wasm binary for the `"cellaris.manifest"`
/// custom section (section ID 0). Returns the raw UTF-8 TOML slice inside `bytes`,
/// or `null` if no manifest custom section is present.
pub fn extractManifestToml(bytes: []const u8) ?[]const u8 {
    var r = Reader{ .bytes = bytes };
    const magic = r.take(4) catch return null;
    if (!std.mem.eql(u8, magic, wasm_magic)) return null;
    const ver = r.readU32Le() catch return null;
    if (ver != wasm_version) return null;

    while (r.pos < r.bytes.len) {
        const sec_id = r.readByte() catch return null;
        const sec_len = r.readU32Leb() catch return null;
        const sec_bytes = r.take(sec_len) catch return null;
        if (sec_id == 0) {
            var sr = Reader{ .bytes = sec_bytes };
            const sec_name = sr.readName() catch continue;
            if (std.mem.eql(u8, sec_name, manifest_mod.custom_section_name)) {
                return sr.bytes[sr.pos..];
            }
        }
    }
    return null;
}

/// Appends a Wasm Custom Section (`sec_id = 0`) named `sec_name` with `payload`
/// to `wasm_bytes`, returning a newly allocated valid Wasm binary.
pub fn appendCustomSection(
    gpa: std.mem.Allocator,
    wasm_bytes: []const u8,
    sec_name: []const u8,
    payload: []const u8,
) ![]u8 {
    var name_len_buf: [5]u8 = undefined;
    const name_len_bytes = encodeU32Leb(@intCast(sec_name.len), &name_len_buf);
    const sec_body_len: u32 = @intCast(name_len_bytes.len + sec_name.len + payload.len);
    var sec_len_buf: [5]u8 = undefined;
    const sec_len_bytes = encodeU32Leb(sec_body_len, &sec_len_buf);

    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.ensureTotalCapacity(gpa, wasm_bytes.len + 1 + sec_len_bytes.len + sec_body_len);
    out.appendSliceAssumeCapacity(wasm_bytes);
    out.appendAssumeCapacity(0x00); // Custom section ID
    out.appendSliceAssumeCapacity(sec_len_bytes);
    out.appendSliceAssumeCapacity(name_len_bytes);
    out.appendSliceAssumeCapacity(sec_name);
    out.appendSliceAssumeCapacity(payload);
    return out.toOwnedSlice(gpa);
}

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
