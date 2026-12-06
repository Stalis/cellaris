//! Layer E — Sandboxed WebAssembly interpreter for DSOS.
//!
//! Executes strictly verified Wasm modules with:
//! * Fuel-based instruction metering (`OutOfFuel` trap on infinite loops / DoS).
//! * Bounded linear memory (`max_memory_pages`), call depth, and value stack.
//! * Strict DSOS Host ABI bindings: the ONLY external calls a guest can ever
//!   make are the 8 functions in `dsos_host.HostFn`.
const std = @import("std");
const dsos_host = @import("../host.zig");
const wasm_mod = @import("module.zig");

pub const Value = u64;
pub const null_ref: u32 = std.math.maxInt(u32);

pub const RunOptions = struct {
    /// Maximum number of Wasm instructions executed before trapping with `OutOfFuel`.
    fuel: u64 = 50_000_000,
    max_memory_pages: u32 = 256,
    max_call_depth: u32 = 256,
    max_stack_values: usize = 16384,
};

pub const TrapError = error{
    OutOfMemory,
    Unreachable,
    OutOfFuel,
    MemoryOutOfBounds,
    TableOutOfBounds,
    CallStackExhausted,
    ValueStackOverflow,
    ValueStackUnderflow,
    DivisionByZero,
    IntegerOverflow,
    InvalidConversionToInteger,
    UndefinedElement,
    IndirectCallTypeMismatch,
    ExportNotFound,
    InvalidArguments,
    UnexpectedDecodeFailure,
};

const LabelKind = enum {
    function,
    block,
    loop,
    if_block,
};

const Label = struct {
    kind: LabelKind,
    arity: u32,
    stack_height: usize,
    continue_pc: u32,
    end_pc: u32,
};

pub const Instance = struct {
    gpa: std.mem.Allocator,
    mod: *const wasm_mod.Module,
    host: *dsos_host.Host,
    options: RunOptions,

    memory: std.ArrayListUnmanaged(u8) = .empty,
    globals: []Value = &.{},
    tables: [][]u32 = &.{},
    dropped_data: []bool = &.{},
    dropped_elems: []bool = &.{},
    stack: std.ArrayListUnmanaged(Value) = .empty,

    fuel_remaining: u64,
    instructions_executed: u64 = 0,
    call_depth: u32 = 0,

    pub fn init(
        gpa: std.mem.Allocator,
        mod: *const wasm_mod.Module,
        host: *dsos_host.Host,
        options: RunOptions,
    ) TrapError!Instance {
        var inst: Instance = .{
            .gpa = gpa,
            .mod = mod,
            .host = host,
            .options = options,
            .fuel_remaining = options.fuel,
        };
        errdefer inst.deinit();

        // Allocate linear memory
        if (mod.memory) |mem_lim| {
            if (mem_lim.min > options.max_memory_pages) return error.MemoryOutOfBounds;
            const initial_bytes = @as(usize, mem_lim.min) * wasm_mod.page_size;
            try inst.memory.resize(gpa, initial_bytes);
            @memset(inst.memory.items, 0);
        }

        // Initialize globals
        inst.globals = try gpa.alloc(Value, mod.globals.len);
        for (mod.globals, 0..) |g, i| {
            inst.globals[i] = evalConst(&inst, g.init);
        }

        // Initialize tables
        inst.tables = try gpa.alloc([]u32, mod.tables.len);
        @memset(inst.tables, &.{});
        for (mod.tables, 0..) |t, i| {
            const tab = try gpa.alloc(u32, t.limits.min);
            @memset(tab, null_ref);
            inst.tables[i] = tab;
        }

        // Populate active element segments
        inst.dropped_elems = try gpa.alloc(bool, mod.elements.len);
        @memset(inst.dropped_elems, false);
        for (mod.elements, 0..) |elem, i| {
            if (elem.mode == .active) {
                const off: u32 = @truncate(evalConst(&inst, elem.offset.?));
                const tab = inst.tables[elem.table_idx];
                if (@as(u64, off) + elem.func_indices.len > tab.len) return error.TableOutOfBounds;
                @memcpy(tab[off..][0..elem.func_indices.len], elem.func_indices);
                inst.dropped_elems[i] = true;
            } else if (elem.mode == .declarative) {
                inst.dropped_elems[i] = true;
            }
        }

        // Populate active data segments
        inst.dropped_data = try gpa.alloc(bool, mod.data_segments.len);
        @memset(inst.dropped_data, false);
        for (mod.data_segments, 0..) |seg, i| {
            if (seg.mode == .active) {
                const off: u32 = @truncate(evalConst(&inst, seg.offset.?));
                if (@as(u64, off) + seg.bytes.len > inst.memory.items.len) return error.MemoryOutOfBounds;
                @memcpy(inst.memory.items[off..][0..seg.bytes.len], seg.bytes);
                inst.dropped_data[i] = true;
            }
        }

        try inst.stack.ensureTotalCapacity(gpa, 256);

        // Execute start function if defined
        if (mod.start_func) |start_idx| {
            try inst.invokeFunc(start_idx);
        }

        return inst;
    }

    pub fn deinit(self: *Instance) void {
        self.memory.deinit(self.gpa);
        if (self.globals.len > 0) self.gpa.free(self.globals);
        for (self.tables) |t| {
            if (t.len > 0) self.gpa.free(t);
        }
        if (self.tables.len > 0) self.gpa.free(self.tables);
        if (self.dropped_data.len > 0) self.gpa.free(self.dropped_data);
        if (self.dropped_elems.len > 0) self.gpa.free(self.dropped_elems);
        self.stack.deinit(self.gpa);
        self.* = undefined;
    }

    /// Invokes an exported function by name, pushing `args` and copying results into `out_results`.
    pub fn callExport(self: *Instance, name: []const u8, args: []const Value, out_results: []Value) TrapError!usize {
        const func_idx = self.mod.findExport(name, .func) orelse return error.ExportNotFound;
        const ft = self.mod.funcType(func_idx) orelse return error.ExportNotFound;
        if (args.len != ft.params.len or out_results.len < ft.results.len) return error.InvalidArguments;

        for (args) |arg| try self.push(arg);
        try self.invokeFunc(func_idx);

        const n_res = ft.results.len;
        if (self.stack.items.len < n_res) return error.ValueStackUnderflow;
        const base = self.stack.items.len - n_res;
        @memcpy(out_results[0..n_res], self.stack.items[base..]);
        self.stack.shrinkRetainingCapacity(base);
        return n_res;
    }

    /// Convenience entrypoint for DSOS guest modules exporting `_start() -> i32` or `_start() -> ()`.
    pub fn runStart(self: *Instance) TrapError!i32 {
        const func_idx = self.mod.findExport("_start", .func) orelse return error.ExportNotFound;
        const ft = self.mod.funcType(func_idx) orelse return error.ExportNotFound;
        if (ft.params.len != 0 or ft.results.len > 1) return error.InvalidArguments;
        try self.invokeFunc(func_idx);
        if (ft.results.len == 1) {
            return asI32(try self.pop());
        }
        return 0;
    }

    fn evalConst(self: *const Instance, expr: wasm_mod.ConstExpr) Value {
        return switch (expr) {
            .i32_const => |v| fromI32(v),
            .i64_const => |v| fromI64(v),
            .f32_const => |v| fromF32(v),
            .f64_const => |v| fromF64(v),
            .global_get => |idx| self.globals[idx],
            .ref_null => null_ref,
            .ref_func => |idx| idx,
        };
    }

    inline fn push(self: *Instance, v: Value) TrapError!void {
        if (self.stack.items.len >= self.options.max_stack_values) return error.ValueStackOverflow;
        try self.stack.append(self.gpa, v);
    }

    inline fn pop(self: *Instance) TrapError!Value {
        if (self.stack.items.len == 0) return error.ValueStackUnderflow;
        return self.stack.pop().?;
    }

    fn invokeFunc(self: *Instance, func_idx: u32) TrapError!void {
        if (func_idx < self.mod.imports.len) {
            return self.invokeHost(self.mod.imports[func_idx].host_fn);
        }
        if (self.call_depth >= self.options.max_call_depth) return error.CallStackExhausted;
        self.call_depth += 1;
        defer self.call_depth -= 1;

        const body = &self.mod.functions[func_idx - @as(u32, @intCast(self.mod.imports.len))];
        const ft = self.mod.types[body.type_idx];
        const param_count = ft.params.len;
        const total_locals = param_count + body.total_non_param_locals;

        if (self.stack.items.len < param_count) return error.ValueStackUnderflow;

        // Allocate locals on stack buffer for common small functions, heap fallback for large ones.
        var small_locals: [64]Value = undefined;
        var heap_locals: ?[]Value = null;
        defer if (heap_locals) |hl| self.gpa.free(hl);

        const locals: []Value = if (total_locals <= small_locals.len)
            small_locals[0..total_locals]
        else blk: {
            const hl = try self.gpa.alloc(Value, total_locals);
            heap_locals = hl;
            break :blk hl;
        };

        const param_base = self.stack.items.len - param_count;
        @memcpy(locals[0..param_count], self.stack.items[param_base..]);
        self.stack.shrinkRetainingCapacity(param_base);
        @memset(locals[param_count..], 0);

        var labels: std.ArrayListUnmanaged(Label) = .empty;
        defer labels.deinit(self.gpa);
        try labels.append(self.gpa, .{
            .kind = .function,
            .arity = @intCast(ft.results.len),
            .stack_height = self.stack.items.len,
            .continue_pc = 0,
            .end_pc = @intCast(body.code.len - 1),
        });

        var r = wasm_mod.Reader{ .bytes = body.code };

        while (true) {
            if (self.fuel_remaining == 0) return error.OutOfFuel;
            self.fuel_remaining -= 1;
            self.instructions_executed += 1;

            const op_pc: u32 = @intCast(r.pos);
            const op = r.readByte() catch return error.UnexpectedDecodeFailure;

            switch (op) {
                0x00 => return error.Unreachable,
                0x01 => {}, // nop

                0x02 => { // block
                    const bt = wasm_mod.readBlockType(&r, @intCast(self.mod.types.len)) catch return error.UnexpectedDecodeFailure;
                    const arity = self.blockArity(bt);
                    const ctrl = body.findControl(op_pc) orelse return error.UnexpectedDecodeFailure;
                    try labels.append(self.gpa, .{
                        .kind = .block,
                        .arity = arity.results,
                        .stack_height = self.stack.items.len - arity.params,
                        .continue_pc = @intCast(r.pos),
                        .end_pc = ctrl.end_pc,
                    });
                },
                0x03 => { // loop
                    const bt = wasm_mod.readBlockType(&r, @intCast(self.mod.types.len)) catch return error.UnexpectedDecodeFailure;
                    const arity = self.blockArity(bt);
                    const ctrl = body.findControl(op_pc) orelse return error.UnexpectedDecodeFailure;
                    try labels.append(self.gpa, .{
                        .kind = .loop,
                        .arity = arity.params,
                        .stack_height = self.stack.items.len - arity.params,
                        .continue_pc = @intCast(r.pos),
                        .end_pc = ctrl.end_pc,
                    });
                },
                0x04 => { // if
                    const bt = wasm_mod.readBlockType(&r, @intCast(self.mod.types.len)) catch return error.UnexpectedDecodeFailure;
                    const arity = self.blockArity(bt);
                    const cond = asI32(try self.pop());
                    const ctrl = body.findControl(op_pc) orelse return error.UnexpectedDecodeFailure;
                    if (cond != 0) {
                        try labels.append(self.gpa, .{
                            .kind = .if_block,
                            .arity = arity.results,
                            .stack_height = self.stack.items.len - arity.params,
                            .continue_pc = @intCast(r.pos),
                            .end_pc = ctrl.end_pc,
                        });
                    } else if (ctrl.else_pc != 0) {
                        try labels.append(self.gpa, .{
                            .kind = .if_block,
                            .arity = arity.results,
                            .stack_height = self.stack.items.len - arity.params,
                            .continue_pc = ctrl.else_pc,
                            .end_pc = ctrl.end_pc,
                        });
                        r.pos = ctrl.else_pc;
                    } else {
                        r.pos = ctrl.end_pc + 1;
                    }
                },
                0x05 => { // else (reached at end of `then` branch)
                    const lbl = labels.pop().?;
                    r.pos = lbl.end_pc + 1;
                },
                0x0b => { // end
                    const lbl = labels.pop().?;
                    if (lbl.kind == .function) return;
                },
                0x0c => { // br
                    const depth = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    if (try self.branch(&labels, depth, &r.pos)) return;
                },
                0x0d => { // br_if
                    const depth = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const cond = asI32(try self.pop());
                    if (cond != 0) {
                        if (try self.branch(&labels, depth, &r.pos)) return;
                    }
                },
                0x0e => { // br_table
                    const count = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const idx = asU32(try self.pop());
                    var chosen: u32 = 0;
                    var i: u32 = 0;
                    while (i < count) : (i += 1) {
                        const target = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                        if (i == idx) chosen = target;
                    }
                    const def_target = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    if (idx >= count) chosen = def_target;
                    if (try self.branch(&labels, chosen, &r.pos)) return;
                },
                0x0f => { // return
                    const fn_depth: u32 = @intCast(labels.items.len - 1);
                    _ = try self.branch(&labels, fn_depth, &r.pos);
                    return;
                },
                0x10 => { // call
                    const target_idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    try self.invokeFunc(target_idx);
                },
                0x11 => { // call_indirect
                    const expected_tidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const table_idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const elem_idx = asU32(try self.pop());
                    const tab = self.tables[table_idx];
                    if (elem_idx >= tab.len) return error.UndefinedElement;
                    const fidx = tab[elem_idx];
                    if (fidx == null_ref) return error.UndefinedElement;
                    const actual_ft = self.mod.funcType(fidx) orelse return error.UndefinedElement;
                    const expected_ft = self.mod.types[expected_tidx];
                    if (!std.mem.eql(wasm_mod.ValType, actual_ft.params, expected_ft.params) or
                        !std.mem.eql(wasm_mod.ValType, actual_ft.results, expected_ft.results))
                    {
                        return error.IndirectCallTypeMismatch;
                    }
                    try self.invokeFunc(fidx);
                },

                // Parametric
                0x1a => _ = try self.pop(), // drop
                0x1b => { // select
                    const c = asI32(try self.pop());
                    const v2 = try self.pop();
                    const v1 = try self.pop();
                    try self.push(if (c != 0) v1 else v2);
                },
                0x1c => { // typed select
                    const n = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    r.pos += n;
                    const c = asI32(try self.pop());
                    const v2 = try self.pop();
                    const v1 = try self.pop();
                    try self.push(if (c != 0) v1 else v2);
                },

                // Variable
                0x20 => { // local.get
                    const idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    try self.push(locals[idx]);
                },
                0x21 => { // local.set
                    const idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    locals[idx] = try self.pop();
                },
                0x22 => { // local.tee
                    const idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const v = try self.pop();
                    locals[idx] = v;
                    try self.push(v);
                },
                0x23 => { // global.get
                    const idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    try self.push(self.globals[idx]);
                },
                0x24 => { // global.set
                    const idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    self.globals[idx] = try self.pop();
                },
                0x25 => { // table.get
                    const tidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const elem_idx = asU32(try self.pop());
                    const tab = self.tables[tidx];
                    if (elem_idx >= tab.len) return error.TableOutOfBounds;
                    try self.push(tab[elem_idx]);
                },
                0x26 => { // table.set
                    const tidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const val: u32 = @truncate(try self.pop());
                    const elem_idx = asU32(try self.pop());
                    const tab = self.tables[tidx];
                    if (elem_idx >= tab.len) return error.TableOutOfBounds;
                    tab[elem_idx] = val;
                },

                // Memory loads
                0x28 => try self.push(fromU32(try self.memLoad(u32, &r))), // i32.load
                0x29 => try self.push(try self.memLoad(u64, &r)), // i64.load
                0x2a => try self.push(fromU32(try self.memLoad(u32, &r))), // f32.load
                0x2b => try self.push(try self.memLoad(u64, &r)), // f64.load
                0x2c => try self.push(fromI32(@as(i32, try self.memLoad(i8, &r)))), // i32.load8_s
                0x2d => try self.push(fromU32(@as(u32, try self.memLoad(u8, &r)))), // i32.load8_u
                0x2e => try self.push(fromI32(@as(i32, try self.memLoad(i16, &r)))), // i32.load16_s
                0x2f => try self.push(fromU32(@as(u32, try self.memLoad(u16, &r)))), // i32.load16_u
                0x30 => try self.push(fromI64(@as(i64, try self.memLoad(i8, &r)))), // i64.load8_s
                0x31 => try self.push(@as(u64, try self.memLoad(u8, &r))), // i64.load8_u
                0x32 => try self.push(fromI64(@as(i64, try self.memLoad(i16, &r)))), // i64.load16_s
                0x33 => try self.push(@as(u64, try self.memLoad(u16, &r))), // i64.load16_u
                0x34 => try self.push(fromI64(@as(i64, try self.memLoad(i32, &r)))), // i64.load32_s
                0x35 => try self.push(@as(u64, try self.memLoad(u32, &r))), // i64.load32_u

                // Memory stores
                0x36 => try self.memStore(u32, &r, asU32(try self.pop())), // i32.store
                0x37 => try self.memStore(u64, &r, try self.pop()), // i64.store
                0x38 => try self.memStore(u32, &r, asU32(try self.pop())), // f32.store
                0x39 => try self.memStore(u64, &r, try self.pop()), // f64.store
                0x3a => try self.memStore(u8, &r, @truncate(try self.pop())), // i32.store8
                0x3b => try self.memStore(u16, &r, @truncate(try self.pop())), // i32.store16
                0x3c => try self.memStore(u8, &r, @truncate(try self.pop())), // i64.store8
                0x3d => try self.memStore(u16, &r, @truncate(try self.pop())), // i64.store16
                0x3e => try self.memStore(u32, &r, @truncate(try self.pop())), // i64.store32

                0x3f => { // memory.size
                    _ = r.readByte() catch return error.UnexpectedDecodeFailure;
                    try self.push(@intCast(self.memory.items.len / wasm_mod.page_size));
                },
                0x40 => { // memory.grow
                    _ = r.readByte() catch return error.UnexpectedDecodeFailure;
                    const delta = asU32(try self.pop());
                    const cur_pages: u32 = @intCast(self.memory.items.len / wasm_mod.page_size);
                    const max_allowed = if (self.mod.memory.?.max) |m| @min(m, self.options.max_memory_pages) else self.options.max_memory_pages;
                    const new_pages = std.math.add(u32, cur_pages, delta) catch {
                        try self.push(fromI32(-1));
                        continue;
                    };
                    if (new_pages > max_allowed) {
                        try self.push(fromI32(-1));
                        continue;
                    }
                    const old_len = self.memory.items.len;
                    const new_len = @as(usize, new_pages) * wasm_mod.page_size;
                    self.memory.resize(self.gpa, new_len) catch {
                        try self.push(fromI32(-1));
                        continue;
                    };
                    @memset(self.memory.items[old_len..new_len], 0);
                    try self.push(fromU32(cur_pages));
                },

                // Constants
                0x41 => try self.push(fromI32(r.readI32Leb() catch return error.UnexpectedDecodeFailure)),
                0x42 => try self.push(fromI64(r.readI64Leb() catch return error.UnexpectedDecodeFailure)),
                0x43 => try self.push(fromU32(r.readU32Le() catch return error.UnexpectedDecodeFailure)),
                0x44 => {
                    const s = r.take(8) catch return error.UnexpectedDecodeFailure;
                    try self.push(std.mem.readInt(u64, s[0..8], .little));
                },

                // i32 comparisons
                0x45 => try self.push(@intFromBool(asU32(try self.pop()) == 0)),
                0x46 => { const b = asU32(try self.pop()); const a = asU32(try self.pop()); try self.push(@intFromBool(a == b)); },
                0x47 => { const b = asU32(try self.pop()); const a = asU32(try self.pop()); try self.push(@intFromBool(a != b)); },
                0x48 => { const b = asI32(try self.pop()); const a = asI32(try self.pop()); try self.push(@intFromBool(a < b)); },
                0x49 => { const b = asU32(try self.pop()); const a = asU32(try self.pop()); try self.push(@intFromBool(a < b)); },
                0x4a => { const b = asI32(try self.pop()); const a = asI32(try self.pop()); try self.push(@intFromBool(a > b)); },
                0x4b => { const b = asU32(try self.pop()); const a = asU32(try self.pop()); try self.push(@intFromBool(a > b)); },
                0x4c => { const b = asI32(try self.pop()); const a = asI32(try self.pop()); try self.push(@intFromBool(a <= b)); },
                0x4d => { const b = asU32(try self.pop()); const a = asU32(try self.pop()); try self.push(@intFromBool(a <= b)); },
                0x4e => { const b = asI32(try self.pop()); const a = asI32(try self.pop()); try self.push(@intFromBool(a >= b)); },
                0x4f => { const b = asU32(try self.pop()); const a = asU32(try self.pop()); try self.push(@intFromBool(a >= b)); },

                // i64 comparisons
                0x50 => try self.push(@intFromBool((try self.pop()) == 0)),
                0x51 => { const b = try self.pop(); const a = try self.pop(); try self.push(@intFromBool(a == b)); },
                0x52 => { const b = try self.pop(); const a = try self.pop(); try self.push(@intFromBool(a != b)); },
                0x53 => { const b = asI64(try self.pop()); const a = asI64(try self.pop()); try self.push(@intFromBool(a < b)); },
                0x54 => { const b = try self.pop(); const a = try self.pop(); try self.push(@intFromBool(a < b)); },
                0x55 => { const b = asI64(try self.pop()); const a = asI64(try self.pop()); try self.push(@intFromBool(a > b)); },
                0x56 => { const b = try self.pop(); const a = try self.pop(); try self.push(@intFromBool(a > b)); },
                0x57 => { const b = asI64(try self.pop()); const a = asI64(try self.pop()); try self.push(@intFromBool(a <= b)); },
                0x58 => { const b = try self.pop(); const a = try self.pop(); try self.push(@intFromBool(a <= b)); },
                0x59 => { const b = asI64(try self.pop()); const a = asI64(try self.pop()); try self.push(@intFromBool(a >= b)); },
                0x5a => { const b = try self.pop(); const a = try self.pop(); try self.push(@intFromBool(a >= b)); },

                // f32 comparisons
                0x5b => { const b = asF32(try self.pop()); const a = asF32(try self.pop()); try self.push(@intFromBool(a == b)); },
                0x5c => { const b = asF32(try self.pop()); const a = asF32(try self.pop()); try self.push(@intFromBool(a != b)); },
                0x5d => { const b = asF32(try self.pop()); const a = asF32(try self.pop()); try self.push(@intFromBool(a < b)); },
                0x5e => { const b = asF32(try self.pop()); const a = asF32(try self.pop()); try self.push(@intFromBool(a > b)); },
                0x5f => { const b = asF32(try self.pop()); const a = asF32(try self.pop()); try self.push(@intFromBool(a <= b)); },
                0x60 => { const b = asF32(try self.pop()); const a = asF32(try self.pop()); try self.push(@intFromBool(a >= b)); },

                // f64 comparisons
                0x61 => { const b = asF64(try self.pop()); const a = asF64(try self.pop()); try self.push(@intFromBool(a == b)); },
                0x62 => { const b = asF64(try self.pop()); const a = asF64(try self.pop()); try self.push(@intFromBool(a != b)); },
                0x63 => { const b = asF64(try self.pop()); const a = asF64(try self.pop()); try self.push(@intFromBool(a < b)); },
                0x64 => { const b = asF64(try self.pop()); const a = asF64(try self.pop()); try self.push(@intFromBool(a > b)); },
                0x65 => { const b = asF64(try self.pop()); const a = asF64(try self.pop()); try self.push(@intFromBool(a <= b)); },
                0x66 => { const b = asF64(try self.pop()); const a = asF64(try self.pop()); try self.push(@intFromBool(a >= b)); },

                // i32 numeric
                0x67 => try self.push(@clz(asU32(try self.pop()))),
                0x68 => try self.push(@ctz(asU32(try self.pop()))),
                0x69 => try self.push(@popCount(asU32(try self.pop()))),
                0x6a => { const b = asU32(try self.pop()); const a = asU32(try self.pop()); try self.push(fromU32(a +% b)); },
                0x6b => { const b = asU32(try self.pop()); const a = asU32(try self.pop()); try self.push(fromU32(a -% b)); },
                0x6c => { const b = asU32(try self.pop()); const a = asU32(try self.pop()); try self.push(fromU32(a *% b)); },
                0x6d => { // i32.div_s
                    const b = asI32(try self.pop());
                    const a = asI32(try self.pop());
                    if (b == 0) return error.DivisionByZero;
                    if (a == std.math.minInt(i32) and b == -1) return error.IntegerOverflow;
                    try self.push(fromI32(@divTrunc(a, b)));
                },
                0x6e => { // i32.div_u
                    const b = asU32(try self.pop());
                    const a = asU32(try self.pop());
                    if (b == 0) return error.DivisionByZero;
                    try self.push(fromU32(a / b));
                },
                0x6f => { // i32.rem_s
                    const b = asI32(try self.pop());
                    const a = asI32(try self.pop());
                    if (b == 0) return error.DivisionByZero;
                    if (a == std.math.minInt(i32) and b == -1) {
                        try self.push(0);
                    } else {
                        try self.push(fromI32(@rem(a, b)));
                    }
                },
                0x70 => { // i32.rem_u
                    const b = asU32(try self.pop());
                    const a = asU32(try self.pop());
                    if (b == 0) return error.DivisionByZero;
                    try self.push(fromU32(a % b));
                },
                0x71 => { const b = asU32(try self.pop()); const a = asU32(try self.pop()); try self.push(fromU32(a & b)); },
                0x72 => { const b = asU32(try self.pop()); const a = asU32(try self.pop()); try self.push(fromU32(a | b)); },
                0x73 => { const b = asU32(try self.pop()); const a = asU32(try self.pop()); try self.push(fromU32(a ^ b)); },
                0x74 => { const b: u5 = @truncate(try self.pop()); const a = asU32(try self.pop()); try self.push(fromU32(a << b)); },
                0x75 => { const b: u5 = @truncate(try self.pop()); const a = asI32(try self.pop()); try self.push(fromI32(a >> b)); },
                0x76 => { const b: u5 = @truncate(try self.pop()); const a = asU32(try self.pop()); try self.push(fromU32(a >> b)); },
                0x77 => { const b: u5 = @truncate(try self.pop()); const a = asU32(try self.pop()); try self.push(fromU32(std.math.rotl(u32, a, b))); },
                0x78 => { const b: u5 = @truncate(try self.pop()); const a = asU32(try self.pop()); try self.push(fromU32(std.math.rotr(u32, a, b))); },

                // i64 numeric
                0x79 => try self.push(@clz(try self.pop())),
                0x7a => try self.push(@ctz(try self.pop())),
                0x7b => try self.push(@popCount(try self.pop())),
                0x7c => { const b = try self.pop(); const a = try self.pop(); try self.push(a +% b); },
                0x7d => { const b = try self.pop(); const a = try self.pop(); try self.push(a -% b); },
                0x7e => { const b = try self.pop(); const a = try self.pop(); try self.push(a *% b); },
                0x7f => { // i64.div_s
                    const b = asI64(try self.pop());
                    const a = asI64(try self.pop());
                    if (b == 0) return error.DivisionByZero;
                    if (a == std.math.minInt(i64) and b == -1) return error.IntegerOverflow;
                    try self.push(fromI64(@divTrunc(a, b)));
                },
                0x80 => { // i64.div_u
                    const b = try self.pop();
                    const a = try self.pop();
                    if (b == 0) return error.DivisionByZero;
                    try self.push(a / b);
                },
                0x81 => { // i64.rem_s
                    const b = asI64(try self.pop());
                    const a = asI64(try self.pop());
                    if (b == 0) return error.DivisionByZero;
                    if (a == std.math.minInt(i64) and b == -1) {
                        try self.push(0);
                    } else {
                        try self.push(fromI64(@rem(a, b)));
                    }
                },
                0x82 => { // i64.rem_u
                    const b = try self.pop();
                    const a = try self.pop();
                    if (b == 0) return error.DivisionByZero;
                    try self.push(a % b);
                },
                0x83 => { const b = try self.pop(); const a = try self.pop(); try self.push(a & b); },
                0x84 => { const b = try self.pop(); const a = try self.pop(); try self.push(a | b); },
                0x85 => { const b = try self.pop(); const a = try self.pop(); try self.push(a ^ b); },
                0x86 => { const b: u6 = @truncate(try self.pop()); const a = try self.pop(); try self.push(a << b); },
                0x87 => { const b: u6 = @truncate(try self.pop()); const a = asI64(try self.pop()); try self.push(fromI64(a >> b)); },
                0x88 => { const b: u6 = @truncate(try self.pop()); const a = try self.pop(); try self.push(a >> b); },
                0x89 => { const b: u6 = @truncate(try self.pop()); const a = try self.pop(); try self.push(std.math.rotl(u64, a, b)); },
                0x8a => { const b: u6 = @truncate(try self.pop()); const a = try self.pop(); try self.push(std.math.rotr(u64, a, b)); },

                // f32 numeric
                0x8b => try self.push(fromF32(@abs(asF32(try self.pop())))),
                0x8c => try self.push(fromF32(-asF32(try self.pop()))),
                0x8d => try self.push(fromF32(@ceil(asF32(try self.pop())))),
                0x8e => try self.push(fromF32(@floor(asF32(try self.pop())))),
                0x8f => try self.push(fromF32(@trunc(asF32(try self.pop())))),
                0x90 => try self.push(fromF32(wasmNearest(f32, asF32(try self.pop())))),
                0x91 => try self.push(fromF32(@sqrt(asF32(try self.pop())))),
                0x92 => { const b = asF32(try self.pop()); const a = asF32(try self.pop()); try self.push(fromF32(a + b)); },
                0x93 => { const b = asF32(try self.pop()); const a = asF32(try self.pop()); try self.push(fromF32(a - b)); },
                0x94 => { const b = asF32(try self.pop()); const a = asF32(try self.pop()); try self.push(fromF32(a * b)); },
                0x95 => { const b = asF32(try self.pop()); const a = asF32(try self.pop()); try self.push(fromF32(a / b)); },
                0x96 => { const b = asF32(try self.pop()); const a = asF32(try self.pop()); try self.push(fromF32(wasmMin(f32, a, b))); },
                0x97 => { const b = asF32(try self.pop()); const a = asF32(try self.pop()); try self.push(fromF32(wasmMax(f32, a, b))); },
                0x98 => { const b = asF32(try self.pop()); const a = asF32(try self.pop()); try self.push(fromF32(std.math.copysign(a, b))); },

                // f64 numeric
                0x99 => try self.push(fromF64(@abs(asF64(try self.pop())))),
                0x9a => try self.push(fromF64(-asF64(try self.pop()))),
                0x9b => try self.push(fromF64(@ceil(asF64(try self.pop())))),
                0x9c => try self.push(fromF64(@floor(asF64(try self.pop())))),
                0x9d => try self.push(fromF64(@trunc(asF64(try self.pop())))),
                0x9e => try self.push(fromF64(wasmNearest(f64, asF64(try self.pop())))),
                0x9f => try self.push(fromF64(@sqrt(asF64(try self.pop())))),
                0xa0 => { const b = asF64(try self.pop()); const a = asF64(try self.pop()); try self.push(fromF64(a + b)); },
                0xa1 => { const b = asF64(try self.pop()); const a = asF64(try self.pop()); try self.push(fromF64(a - b)); },
                0xa2 => { const b = asF64(try self.pop()); const a = asF64(try self.pop()); try self.push(fromF64(a * b)); },
                0xa3 => { const b = asF64(try self.pop()); const a = asF64(try self.pop()); try self.push(fromF64(a / b)); },
                0xa4 => { const b = asF64(try self.pop()); const a = asF64(try self.pop()); try self.push(fromF64(wasmMin(f64, a, b))); },
                0xa5 => { const b = asF64(try self.pop()); const a = asF64(try self.pop()); try self.push(fromF64(wasmMax(f64, a, b))); },
                0xa6 => { const b = asF64(try self.pop()); const a = asF64(try self.pop()); try self.push(fromF64(std.math.copysign(a, b))); },

                // Conversions
                0xa7 => try self.push(fromU32(@truncate(try self.pop()))), // i32.wrap_i64
                0xa8 => try self.push(fromI32(try truncFloatToInt(i32, f32, asF32(try self.pop())))),
                0xa9 => try self.push(fromU32(try truncFloatToInt(u32, f32, asF32(try self.pop())))),
                0xaa => try self.push(fromI32(try truncFloatToInt(i32, f64, asF64(try self.pop())))),
                0xab => try self.push(fromU32(try truncFloatToInt(u32, f64, asF64(try self.pop())))),
                0xac => try self.push(fromI64(@as(i64, asI32(try self.pop())))), // i64.extend_i32_s
                0xad => try self.push(@as(u64, asU32(try self.pop()))), // i64.extend_i32_u
                0xae => try self.push(fromI64(try truncFloatToInt(i64, f32, asF32(try self.pop())))),
                0xaf => try self.push(try truncFloatToInt(u64, f32, asF32(try self.pop()))),
                0xb0 => try self.push(fromI64(try truncFloatToInt(i64, f64, asF64(try self.pop())))),
                0xb1 => try self.push(try truncFloatToInt(u64, f64, asF64(try self.pop()))),
                0xb2 => try self.push(fromF32(@floatFromInt(asI32(try self.pop())))),
                0xb3 => try self.push(fromF32(@floatFromInt(asU32(try self.pop())))),
                0xb4 => try self.push(fromF32(@floatFromInt(asI64(try self.pop())))),
                0xb5 => try self.push(fromF32(@floatFromInt(try self.pop()))),
                0xb6 => try self.push(fromF32(@floatCast(asF64(try self.pop())))),
                0xb7 => try self.push(fromF64(@floatFromInt(asI32(try self.pop())))),
                0xb8 => try self.push(fromF64(@floatFromInt(asU32(try self.pop())))),
                0xb9 => try self.push(fromF64(@floatFromInt(asI64(try self.pop())))),
                0xba => try self.push(fromF64(@floatFromInt(try self.pop()))),
                0xbb => try self.push(fromF64(@floatCast(asF32(try self.pop())))),
                0xbc => try self.push(fromU32(asU32(try self.pop()))), // i32.reinterpret_f32
                0xbd => try self.push(try self.pop()), // i64.reinterpret_f64
                0xbe => try self.push(fromU32(asU32(try self.pop()))), // f32.reinterpret_i32
                0xbf => try self.push(try self.pop()), // f64.reinterpret_i64

                // Sign-extension ops
                0xc0 => try self.push(fromI32(@as(i32, @as(i8, @truncate(asI32(try self.pop())))))), // i32.extend8_s
                0xc1 => try self.push(fromI32(@as(i32, @as(i16, @truncate(asI32(try self.pop())))))), // i32.extend16_s
                0xc2 => try self.push(fromI64(@as(i64, @as(i8, @truncate(asI64(try self.pop())))))), // i64.extend8_s
                0xc3 => try self.push(fromI64(@as(i64, @as(i16, @truncate(asI64(try self.pop())))))), // i64.extend16_s
                0xc4 => try self.push(fromI64(@as(i64, @as(i32, @truncate(asI64(try self.pop())))))), // i64.extend32_s

                // Reference ops
                0xd0 => {
                    _ = r.readByte() catch return error.UnexpectedDecodeFailure;
                    try self.push(null_ref);
                },
                0xd1 => try self.push(@intFromBool(@as(u32, @truncate(try self.pop())) == null_ref)),
                0xd2 => try self.push(r.readU32Leb() catch return error.UnexpectedDecodeFailure),

                // 0xfc prefix: saturating trunc + bulk memory/table ops
                0xfc => {
                    const sub = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    switch (sub) {
                        0 => try self.push(fromI32(truncSatFloatToInt(i32, f32, asF32(try self.pop())))),
                        1 => try self.push(fromU32(truncSatFloatToInt(u32, f32, asF32(try self.pop())))),
                        2 => try self.push(fromI32(truncSatFloatToInt(i32, f64, asF64(try self.pop())))),
                        3 => try self.push(fromU32(truncSatFloatToInt(u32, f64, asF64(try self.pop())))),
                        4 => try self.push(fromI64(truncSatFloatToInt(i64, f32, asF32(try self.pop())))),
                        5 => try self.push(truncSatFloatToInt(u64, f32, asF32(try self.pop()))),
                        6 => try self.push(fromI64(truncSatFloatToInt(i64, f64, asF64(try self.pop())))),
                        7 => try self.push(truncSatFloatToInt(u64, f64, asF64(try self.pop()))),
                        8 => { // memory.init
                            const didx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                            _ = r.readByte() catch return error.UnexpectedDecodeFailure;
                            const len = asU32(try self.pop());
                            const src = asU32(try self.pop());
                            const dst = asU32(try self.pop());
                            const seg = if (self.dropped_data[didx]) &[_]u8{} else self.mod.data_segments[didx].bytes;
                            if (@as(u64, src) + len > seg.len or @as(u64, dst) + len > self.memory.items.len) {
                                return error.MemoryOutOfBounds;
                            }
                            if (len > 0) @memcpy(self.memory.items[dst..][0..len], seg[src..][0..len]);
                        },
                        9 => { // data.drop
                            const didx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                            self.dropped_data[didx] = true;
                        },
                        10 => { // memory.copy
                            _ = r.readByte() catch return error.UnexpectedDecodeFailure;
                            _ = r.readByte() catch return error.UnexpectedDecodeFailure;
                            const len = asU32(try self.pop());
                            const src = asU32(try self.pop());
                            const dst = asU32(try self.pop());
                            if (@as(u64, src) + len > self.memory.items.len or @as(u64, dst) + len > self.memory.items.len) {
                                return error.MemoryOutOfBounds;
                            }
                            if (len > 0) {
                                if (dst <= src) {
                                    std.mem.copyForwards(u8, self.memory.items[dst..][0..len], self.memory.items[src..][0..len]);
                                } else {
                                    std.mem.copyBackwards(u8, self.memory.items[dst..][0..len], self.memory.items[src..][0..len]);
                                }
                            }
                        },
                        11 => { // memory.fill
                            _ = r.readByte() catch return error.UnexpectedDecodeFailure;
                            const len = asU32(try self.pop());
                            const val: u8 = @truncate(try self.pop());
                            const dst = asU32(try self.pop());
                            if (@as(u64, dst) + len > self.memory.items.len) return error.MemoryOutOfBounds;
                            if (len > 0) @memset(self.memory.items[dst..][0..len], val);
                        },
                        12 => { // table.init
                            const eidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                            const tidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                            const len = asU32(try self.pop());
                            const src = asU32(try self.pop());
                            const dst = asU32(try self.pop());
                            const elem = if (self.dropped_elems[eidx]) &[_]u32{} else self.mod.elements[eidx].func_indices;
                            const tab = self.tables[tidx];
                            if (@as(u64, src) + len > elem.len or @as(u64, dst) + len > tab.len) return error.TableOutOfBounds;
                            if (len > 0) @memcpy(tab[dst..][0..len], elem[src..][0..len]);
                        },
                        13 => { // elem.drop
                            const eidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                            self.dropped_elems[eidx] = true;
                        },
                        14 => { // table.copy
                            const dst_t = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                            const src_t = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                            const len = asU32(try self.pop());
                            const src = asU32(try self.pop());
                            const dst = asU32(try self.pop());
                            const st = self.tables[src_t];
                            const dt = self.tables[dst_t];
                            if (@as(u64, src) + len > st.len or @as(u64, dst) + len > dt.len) return error.TableOutOfBounds;
                            if (len > 0) {
                                if (dst <= src or dst_t != src_t) {
                                    std.mem.copyForwards(u32, dt[dst..][0..len], st[src..][0..len]);
                                } else {
                                    std.mem.copyBackwards(u32, dt[dst..][0..len], st[src..][0..len]);
                                }
                            }
                        },
                        16 => { // table.size
                            const tidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                            try self.push(@intCast(self.tables[tidx].len));
                        },
                        17 => { // table.fill
                            const tidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                            const len = asU32(try self.pop());
                            const val: u32 = @truncate(try self.pop());
                            const dst = asU32(try self.pop());
                            const tab = self.tables[tidx];
                            if (@as(u64, dst) + len > tab.len) return error.TableOutOfBounds;
                            if (len > 0) @memset(tab[dst..][0..len], val);
                        },
                        else => return error.UnexpectedDecodeFailure,
                    }
                },
                else => return error.UnexpectedDecodeFailure,
            }
        }
    }

    fn invokeHost(self: *Instance, f: dsos_host.HostFn) TrapError!void {
        const mem = self.memory.items;
        switch (f) {
            .cap_count => {
                try self.push(fromI32(self.host.capCount()));
            },
            .cap_info => {
                const out_ptr = asI32(try self.pop());
                const cap_id = asI32(try self.pop());
                try self.push(fromI32(self.host.capInfo(mem, cap_id, out_ptr)));
            },
            .submit => {
                const out_op_id_ptr = asI32(try self.pop());
                const req_len = asI32(try self.pop());
                const req_ptr = asI32(try self.pop());
                const opcode = asI32(try self.pop());
                const cap_id = asI32(try self.pop());
                try self.push(fromI32(self.host.submit(mem, cap_id, opcode, req_ptr, req_len, out_op_id_ptr)));
            },
            .poll => {
                const op_id = asI64(try self.pop());
                const cap_id = asI32(try self.pop());
                try self.push(fromI32(self.host.poll(cap_id, op_id)));
            },
            .wait => {
                const out_meta_ptr = asI32(try self.pop());
                const out_buf_cap = asI32(try self.pop());
                const out_buf_ptr = asI32(try self.pop());
                const timeout_ms = asI64(try self.pop());
                const op_id = asI64(try self.pop());
                const cap_id = asI32(try self.pop());
                try self.push(fromI32(self.host.wait(mem, cap_id, op_id, timeout_ms, out_buf_ptr, out_buf_cap, out_meta_ptr)));
            },
            .wait_any => {
                const out_op_id_ptr = asI32(try self.pop());
                const timeout_ms = asI64(try self.pop());
                const cap_id = asI32(try self.pop());
                try self.push(fromI32(self.host.waitAny(mem, cap_id, timeout_ms, out_op_id_ptr)));
            },
            .abandon => {
                const op_id = asI64(try self.pop());
                const cap_id = asI32(try self.pop());
                try self.push(fromI32(self.host.abandon(cap_id, op_id)));
            },
            .log => {
                const len = asI32(try self.pop());
                const ptr = asI32(try self.pop());
                try self.push(fromI32(self.host.logMsg(mem, ptr, len)));
            },
        }
    }

    fn branch(self: *Instance, labels: *std.ArrayListUnmanaged(Label), depth: u32, pc: *usize) TrapError!bool {
        if (depth >= labels.items.len) return error.UnexpectedDecodeFailure;
        const target_idx = labels.items.len - 1 - depth;
        const lbl = labels.items[target_idx];

        const arity = lbl.arity;
        if (self.stack.items.len < arity) return error.ValueStackUnderflow;
        const val_base = self.stack.items.len - arity;
        if (val_base != lbl.stack_height) {
            std.mem.copyForwards(Value, self.stack.items[lbl.stack_height..][0..arity], self.stack.items[val_base..][0..arity]);
        }
        self.stack.shrinkRetainingCapacity(lbl.stack_height + arity);

        switch (lbl.kind) {
            .loop => {
                labels.shrinkRetainingCapacity(target_idx + 1);
                pc.* = lbl.continue_pc;
                return false;
            },
            .function => {
                labels.shrinkRetainingCapacity(0);
                return true;
            },
            .block, .if_block => {
                labels.shrinkRetainingCapacity(target_idx);
                pc.* = lbl.end_pc + 1;
                return false;
            },
        }
    }

    fn blockArity(self: *const Instance, bt: wasm_mod.BlockType) struct { params: u32, results: u32 } {
        return switch (bt) {
            .empty => .{ .params = 0, .results = 0 },
            .val => .{ .params = 0, .results = 1 },
            .type_idx => |tidx| blk: {
                const ft = self.mod.types[tidx];
                break :blk .{ .params = @intCast(ft.params.len), .results = @intCast(ft.results.len) };
            },
        };
    }

    fn memLoad(self: *Instance, comptime T: type, r: *wasm_mod.Reader) TrapError!T {
        _ = r.readU32Leb() catch return error.UnexpectedDecodeFailure; // align
        const offset = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
        const base = asU32(try self.pop());
        const ea: u64 = @as(u64, base) + @as(u64, offset);
        const size = @sizeOf(T);
        if (ea + size > self.memory.items.len) return error.MemoryOutOfBounds;
        const idx: usize = @intCast(ea);
        return std.mem.readInt(T, self.memory.items[idx..][0..size], .little);
    }

    fn memStore(self: *Instance, comptime T: type, r: *wasm_mod.Reader, val: T) TrapError!void {
        _ = r.readU32Leb() catch return error.UnexpectedDecodeFailure; // align
        const offset = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
        const base = asU32(try self.pop());
        const ea: u64 = @as(u64, base) + @as(u64, offset);
        const size = @sizeOf(T);
        if (ea + size > self.memory.items.len) return error.MemoryOutOfBounds;
        const idx: usize = @intCast(ea);
        std.mem.writeInt(T, self.memory.items[idx..][0..size], val, .little);
    }
};

pub inline fn asU32(v: Value) u32 {
    return @truncate(v);
}

pub inline fn asI32(v: Value) i32 {
    return @bitCast(asU32(v));
}

pub inline fn asI64(v: Value) i64 {
    return @bitCast(v);
}

pub inline fn asF32(v: Value) f32 {
    return @bitCast(asU32(v));
}

pub inline fn asF64(v: Value) f64 {
    return @bitCast(v);
}

pub inline fn fromU32(v: u32) Value {
    return @as(u64, v);
}

pub inline fn fromI32(v: i32) Value {
    return @as(u64, @as(u32, @bitCast(v)));
}

pub inline fn fromI64(v: i64) Value {
    return @bitCast(v);
}

pub inline fn fromF32(v: f32) Value {
    return @as(u64, @as(u32, @bitCast(v)));
}

pub inline fn fromF64(v: f64) Value {
    return @bitCast(v);
}

fn wasmNearest(comptime F: type, x: F) F {
    if (std.math.isNan(x) or std.math.isInf(x) or x == 0) return x;
    const fl = @floor(x);
    const diff = x - fl;
    if (diff < 0.5) return fl;
    if (diff > 0.5) return fl + 1.0;
    // Exact half: round to even
    const half = @floor(fl / 2.0) * 2.0;
    return if (half == fl) fl else fl + 1.0;
}

fn wasmMin(comptime F: type, a: F, b: F) F {
    if (std.math.isNan(a) or std.math.isNan(b)) return std.math.nan(F);
    if (a == 0 and b == 0) {
        return if (std.math.signbit(a) or std.math.signbit(b)) -@as(F, 0.0) else 0.0;
    }
    return @min(a, b);
}

fn wasmMax(comptime F: type, a: F, b: F) F {
    if (std.math.isNan(a) or std.math.isNan(b)) return std.math.nan(F);
    if (a == 0 and b == 0) {
        return if (!std.math.signbit(a) or !std.math.signbit(b)) 0.0 else -@as(F, 0.0);
    }
    return @max(a, b);
}

fn truncFloatToInt(comptime I: type, comptime F: type, x: F) TrapError!I {
    if (std.math.isNan(x)) return error.InvalidConversionToInteger;
    if (std.math.isInf(x)) return error.IntegerOverflow;
    const t = @trunc(x);
    const min_f: f64 = @floatFromInt(std.math.minInt(I));
    const max_plus1: f64 = switch (I) {
        i32 => 2147483648.0,
        u32 => 4294967296.0,
        i64 => 9223372036854775808.0,
        u64 => 18446744073709551616.0,
        else => @compileError("unsupported int type"),
    };
    const tf: f64 = @floatCast(t);
    if (tf < min_f or tf >= max_plus1) return error.IntegerOverflow;
    return @intFromFloat(t);
}

fn truncSatFloatToInt(comptime I: type, comptime F: type, x: F) I {
    if (std.math.isNan(x)) return 0;
    const min_f: f64 = @floatFromInt(std.math.minInt(I));
    const max_plus1: f64 = switch (I) {
        i32 => 2147483648.0,
        u32 => 4294967296.0,
        i64 => 9223372036854775808.0,
        u64 => 18446744073709551616.0,
        else => @compileError("unsupported int type"),
    };
    const tf: f64 = @floatCast(@trunc(x));
    if (tf < min_f) return std.math.minInt(I);
    if (tf >= max_plus1) return std.math.maxInt(I);
    return @intFromFloat(@trunc(x));
}
