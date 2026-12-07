//! Layer E — Resumable, sandboxed WebAssembly interpreter for Cellaris.
//!
//! Uses an explicit `CallFrame` stack (`Fiber`) with NO host recursion so
//! multiple Go-style goroutines can execute concurrently via fuel-quantum
//! preemption (`step(fiber, quantum)`) and non-blocking `cellaris.wait` parking.
//!
//! Safety guarantees:
//! * Fuel-based instruction metering (`OutOfFuel` trap on infinite loops / DoS).
//! * Bounded linear memory (`max_memory_pages`), call depth, and value stack.
//! * Per-goroutine shadow stack isolation (saves/restores `__stack_pointer`
//!   global across context switches).
//! * Strict Cellaris Host ABI bindings: the ONLY external calls a guest can ever
//!   make are the 8 functions in `exec_host.HostFn`.
const std = @import("std");
const exec_host = @import("../host.zig");
const wasm_mod = @import("module.zig");

pub const Value = u64;
pub const null_ref: u32 = std.math.maxInt(u32);

pub const RunOptions = struct {
    /// Maximum total Wasm instructions executed before trapping with `OutOfFuel`.
    /// `null` disables the lifetime fuel cap (for long-lived servers/daemons),
    /// while per-turn `quantum` preemption still applies in the scheduler.
    fuel: ?u64 = 50_000_000,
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

pub const CallFrame = struct {
    func_idx: u32,
    pc: usize,
    locals_base: usize,
    locals_len: usize,
    labels_base: usize,
};

pub const BlockedWait = struct {
    cap_id: i32,
    op_id: i64,
    timeout_ms: i64,
    out_buf_ptr: i32,
    out_buf_cap: i32,
    out_meta_ptr: i32,
};

pub const BlockedWaitAny = struct {
    cap_id: i32,
    timeout_ms: i64,
    out_op_id_ptr: i32,
};

pub const BlockedCall = union(enum) {
    wait: BlockedWait,
    wait_any: BlockedWaitAny,
};

pub const StepOutcome = union(enum) {
    /// Fuel quantum exhausted; fiber remains runnable.
    yielded,
    /// Fiber called `cellaris.wait` / `cellaris.wait_any` on a pending async operation.
    blocked: BlockedCall,
    /// Entry function returned cleanly.
    exited: i64,
};

pub const StackRegion = struct {
    base: u32,
    size: u32,

    pub fn topSp(self: StackRegion) u32 {
        return (self.base + self.size) & ~@as(u32, 15);
    }
};

/// Independent goroutine execution state within a Wasm `Instance`.
pub const Fiber = struct {
    stack: std.ArrayListUnmanaged(Value) = .empty,
    locals_pool: std.ArrayListUnmanaged(Value) = .empty,
    labels: std.ArrayListUnmanaged(Label) = .empty,
    frames: std.ArrayListUnmanaged(CallFrame) = .empty,
    saved_sp: ?u32 = null,
    entry_result_type: ?wasm_mod.ValType = null,

    pub fn deinit(self: *Fiber, gpa: std.mem.Allocator) void {
        self.stack.deinit(gpa);
        self.locals_pool.deinit(gpa);
        self.labels.deinit(gpa);
        self.frames.deinit(gpa);
        self.* = undefined;
    }

    pub fn pushResult(self: *Fiber, gpa: std.mem.Allocator, max_stack: usize, v: Value) TrapError!void {
        if (self.stack.items.len >= max_stack) return error.ValueStackOverflow;
        try self.stack.append(gpa, v);
    }
};

pub const Instance = struct {
    gpa: std.mem.Allocator,
    mod: *const wasm_mod.Module,
    host: *exec_host.Host,
    options: RunOptions,

    memory: std.ArrayListUnmanaged(u8) = .empty,
    globals: []Value = &.{},
    tables: [][]u32 = &.{},
    dropped_data: []bool = &.{},
    dropped_elems: []bool = &.{},

    /// Index of the Wasm shadow stack pointer global (`__stack_pointer`, mutable i32).
    sp_global_idx: ?u32 = null,
    free_stacks: std.ArrayListUnmanaged(StackRegion) = .empty,

    fuel_remaining: ?u64,
    instructions_executed: u64 = 0,

    pub fn init(
        gpa: std.mem.Allocator,
        mod: *const wasm_mod.Module,
        host: *exec_host.Host,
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

        // Initialize globals and detect LLVM/Clang/Zig `__stack_pointer`:
        // either explicitly exported as "__stack_pointer", or global 0 when it is a
        // mutable i32 initialized to a non-zero 16-byte-aligned address >= 4096.
        // Compilers without a shadow stack (e.g. AssemblyScript) leave sp_global_idx = null.
        const exported_sp = mod.findExport("__stack_pointer", .global);
        inst.globals = try gpa.alloc(Value, mod.globals.len);
        for (mod.globals, 0..) |g, i| {
            inst.globals[i] = evalConst(&inst, g.init);
        }
        if (exported_sp) |sp_idx| {
            if (sp_idx < mod.globals.len and mod.globals[sp_idx].mutable and mod.globals[sp_idx].val_type == .i32) {
                inst.sp_global_idx = sp_idx;
            }
        } else if (mod.globals.len > 0 and mod.globals[0].mutable and mod.globals[0].val_type == .i32) {
            const init_sp = asU32(inst.globals[0]);
            if (init_sp >= 4096 and (init_sp & 15) == 0 and init_sp <= inst.memory.items.len) {
                inst.sp_global_idx = 0;
            }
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

        // Execute start function if defined
        if (mod.start_func) |start_idx| {
            var start_fiber = try inst.createFiber(start_idx, &.{}, inst.currentSp());
            defer start_fiber.deinit(gpa);
            while (true) {
                switch (try inst.step(&start_fiber, std.math.maxInt(u64), true)) {
                    .exited => break,
                    .yielded => continue,
                    .blocked => return error.UnexpectedDecodeFailure,
                }
            }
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
        self.free_stacks.deinit(self.gpa);
        self.* = undefined;
    }

    pub fn currentSp(self: *const Instance) ?u32 {
        if (self.sp_global_idx) |idx| return asU32(self.globals[idx]);
        return null;
    }

    /// Allocates a dedicated shadow stack slice in linear memory for a spawned goroutine.
    pub fn allocGoroutineStack(self: *Instance, requested_size: u32) TrapError!StackRegion {
        const size: u32 = std.mem.alignForward(u32, @max(requested_size, 4096), 16);
        for (self.free_stacks.items, 0..) |reg, i| {
            if (reg.size >= size) {
                return self.free_stacks.swapRemove(i);
            }
        }

        if (self.mod.memory == null) return error.MemoryOutOfBounds;
        const cur_pages: u32 = @intCast(self.memory.items.len / wasm_mod.page_size);
        const pages_needed: u32 = (size + wasm_mod.page_size - 1) / wasm_mod.page_size;
        const max_allowed = if (self.mod.memory.?.max) |m| @min(m, self.options.max_memory_pages) else self.options.max_memory_pages;
        const new_pages = std.math.add(u32, cur_pages, pages_needed) catch return error.MemoryOutOfBounds;
        if (new_pages > max_allowed) return error.MemoryOutOfBounds;

        const base: u32 = @intCast(self.memory.items.len);
        const new_len = @as(usize, new_pages) * wasm_mod.page_size;
        try self.memory.resize(self.gpa, new_len);
        @memset(self.memory.items[base..new_len], 0);

        const total_alloc = pages_needed * wasm_mod.page_size;
        const chosen: StackRegion = .{ .base = base, .size = size };
        // Keep leftover half of the page available for the next goroutine!
        const rem = total_alloc - size;
        if (rem >= size) {
            try self.free_stacks.append(self.gpa, .{ .base = base + size, .size = rem });
        }
        return chosen;
    }

    pub fn freeGoroutineStack(self: *Instance, reg: StackRegion) void {
        self.free_stacks.append(self.gpa, reg) catch {};
    }

    /// Resolves a Wasm funcref table index (e.g. `@intFromPtr(&workerFn)`) and
    /// validates that its signature is compatible with a goroutine entry `(i64) -> (i64|i32|void)`.
    pub fn resolveSpawnTarget(self: *const Instance, func_ref: u32) ?u32 {
        if (self.tables.len == 0) return null;
        const tab = self.tables[0];
        if (func_ref >= tab.len) return null;
        const func_idx = tab[func_ref];
        if (func_idx == null_ref or func_idx < self.mod.imports.len) return null;
        const ft = self.mod.funcType(func_idx) orelse return null;
        if (ft.params.len != 1 or ft.params[0] != .i64) return null;
        if (ft.results.len > 1) return null;
        if (ft.results.len == 1 and ft.results[0] != .i64 and ft.results[0] != .i32) return null;
        return func_idx;
    }

    /// Creates an initialized `Fiber` ready to execute `func_idx` via `step()`.
    pub fn createFiber(self: *Instance, func_idx: u32, args: []const Value, saved_sp: ?u32) TrapError!Fiber {
        const ft = self.mod.funcType(func_idx) orelse return error.ExportNotFound;
        if (args.len != ft.params.len) return error.InvalidArguments;
        if (func_idx < self.mod.imports.len) return error.InvalidArguments;

        var fiber: Fiber = .{
            .saved_sp = saved_sp,
            .entry_result_type = if (ft.results.len == 1) ft.results[0] else null,
        };
        errdefer fiber.deinit(self.gpa);

        try fiber.stack.ensureTotalCapacity(self.gpa, 128);
        for (args) |arg| try self.pushVal(&fiber, arg);
        try self.pushFrame(&fiber, func_idx);
        return fiber;
    }

    /// Convenience entrypoint for standalone synchronous execution (backwards compatible).
    pub fn callExport(self: *Instance, name: []const u8, args: []const Value, out_results: []Value) TrapError!usize {
        const func_idx = self.mod.findExport(name, .func) orelse return error.ExportNotFound;
        const ft = self.mod.funcType(func_idx) orelse return error.ExportNotFound;
        if (args.len != ft.params.len or out_results.len < ft.results.len) return error.InvalidArguments;

        var fiber = try self.createFiber(func_idx, args, self.currentSp());
        defer fiber.deinit(self.gpa);

        while (true) {
            switch (try self.step(&fiber, std.math.maxInt(u64), true)) {
                .exited => |val| {
                    if (ft.results.len == 1) {
                        out_results[0] = @bitCast(val);
                    }
                    return ft.results.len;
                },
                .yielded => continue,
                .blocked => return error.UnexpectedDecodeFailure,
            }
        }
    }

    /// Convenience entrypoint for Cellaris guest modules exporting `_start() -> i32` or `_start() -> ()`.
    pub fn runStart(self: *Instance) TrapError!i32 {
        const func_idx = self.mod.findExport("_start", .func) orelse return error.ExportNotFound;
        const ft = self.mod.funcType(func_idx) orelse return error.ExportNotFound;
        if (ft.params.len != 0 or ft.results.len > 1) return error.InvalidArguments;

        var fiber = try self.createFiber(func_idx, &.{}, self.currentSp());
        defer fiber.deinit(self.gpa);

        while (true) {
            switch (try self.step(&fiber, std.math.maxInt(u64), true)) {
                .exited => |val| return @truncate(val),
                .yielded => continue,
                .blocked => return error.UnexpectedDecodeFailure,
            }
        }
    }

    /// Executes `fiber` for up to `quantum` Wasm instructions without host recursion.
    /// Restores/saves `__stack_pointer` around execution for safe goroutine multiplexing.
    pub fn step(self: *Instance, fiber: *Fiber, quantum: u64, allow_block_host_wait: bool) TrapError!StepOutcome {
        if (self.sp_global_idx) |sp_idx| {
            if (fiber.saved_sp) |sp| self.globals[sp_idx] = fromU32(sp);
        }
        defer {
            if (self.sp_global_idx) |sp_idx| {
                fiber.saved_sp = asU32(self.globals[sp_idx]);
            }
        }

        var budget = quantum;

        while (fiber.frames.items.len > 0) {
            if (budget == 0) return .yielded;
            if (self.fuel_remaining) |*rem| {
                if (rem.* == 0) return error.OutOfFuel;
                rem.* -= 1;
            }
            budget -= 1;
            self.instructions_executed += 1;

            const frame_idx = fiber.frames.items.len - 1;
            const func_idx = fiber.frames.items[frame_idx].func_idx;
            const locals_base = fiber.frames.items[frame_idx].locals_base;
            const locals_len = fiber.frames.items[frame_idx].locals_len;
            const labels_base = fiber.frames.items[frame_idx].labels_base;

            const body = &self.mod.functions[func_idx - @as(u32, @intCast(self.mod.imports.len))];
            var r = wasm_mod.Reader{ .bytes = body.code, .pos = fiber.frames.items[frame_idx].pc };

            const op_pc: u32 = @intCast(r.pos);
            const op = r.readByte() catch return error.UnexpectedDecodeFailure;

            switch (op) {
                0x00 => return error.Unreachable,
                0x01 => {
                    fiber.frames.items[frame_idx].pc = r.pos;
                },

                0x02 => { // block
                    const bt = wasm_mod.readBlockType(&r, @intCast(self.mod.types.len)) catch return error.UnexpectedDecodeFailure;
                    const arity = self.blockArity(bt);
                    const ctrl = body.findControl(op_pc) orelse return error.UnexpectedDecodeFailure;
                    try fiber.labels.append(self.gpa, .{
                        .kind = .block,
                        .arity = arity.results,
                        .stack_height = fiber.stack.items.len - arity.params,
                        .continue_pc = @intCast(r.pos),
                        .end_pc = ctrl.end_pc,
                    });
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0x03 => { // loop
                    const bt = wasm_mod.readBlockType(&r, @intCast(self.mod.types.len)) catch return error.UnexpectedDecodeFailure;
                    const arity = self.blockArity(bt);
                    const ctrl = body.findControl(op_pc) orelse return error.UnexpectedDecodeFailure;
                    try fiber.labels.append(self.gpa, .{
                        .kind = .loop,
                        .arity = arity.params,
                        .stack_height = fiber.stack.items.len - arity.params,
                        .continue_pc = @intCast(r.pos),
                        .end_pc = ctrl.end_pc,
                    });
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0x04 => { // if
                    const bt = wasm_mod.readBlockType(&r, @intCast(self.mod.types.len)) catch return error.UnexpectedDecodeFailure;
                    const arity = self.blockArity(bt);
                    const cond = asI32(try popVal(fiber));
                    const ctrl = body.findControl(op_pc) orelse return error.UnexpectedDecodeFailure;
                    if (cond != 0) {
                        try fiber.labels.append(self.gpa, .{
                            .kind = .if_block,
                            .arity = arity.results,
                            .stack_height = fiber.stack.items.len - arity.params,
                            .continue_pc = @intCast(r.pos),
                            .end_pc = ctrl.end_pc,
                        });
                        fiber.frames.items[frame_idx].pc = r.pos;
                    } else if (ctrl.else_pc != 0) {
                        try fiber.labels.append(self.gpa, .{
                            .kind = .if_block,
                            .arity = arity.results,
                            .stack_height = fiber.stack.items.len - arity.params,
                            .continue_pc = ctrl.else_pc,
                            .end_pc = ctrl.end_pc,
                        });
                        fiber.frames.items[frame_idx].pc = ctrl.else_pc;
                    } else {
                        fiber.frames.items[frame_idx].pc = ctrl.end_pc + 1;
                    }
                },
                0x05 => { // else
                    const lbl = fiber.labels.pop().?;
                    fiber.frames.items[frame_idx].pc = lbl.end_pc + 1;
                },
                0x0b => { // end
                    const lbl = fiber.labels.pop().?;
                    if (lbl.kind == .function) {
                        if (try self.popFrame(fiber)) |exit_val| return .{ .exited = exit_val };
                    } else {
                        fiber.frames.items[frame_idx].pc = r.pos;
                    }
                },
                0x0c => { // br
                    const depth = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    if (try self.branchFrame(fiber, labels_base, depth, &r.pos)) {
                        if (try self.popFrame(fiber)) |exit_val| return .{ .exited = exit_val };
                    } else {
                        fiber.frames.items[frame_idx].pc = r.pos;
                    }
                },
                0x0d => { // br_if
                    const depth = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const cond = asI32(try popVal(fiber));
                    if (cond != 0) {
                        if (try self.branchFrame(fiber, labels_base, depth, &r.pos)) {
                            if (try self.popFrame(fiber)) |exit_val| return .{ .exited = exit_val };
                        } else {
                            fiber.frames.items[frame_idx].pc = r.pos;
                        }
                    } else {
                        fiber.frames.items[frame_idx].pc = r.pos;
                    }
                },
                0x0e => { // br_table
                    const count = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const idx = asU32(try popVal(fiber));
                    var chosen: u32 = 0;
                    var i: u32 = 0;
                    while (i < count) : (i += 1) {
                        const target = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                        if (i == idx) chosen = target;
                    }
                    const def_target = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    if (idx >= count) chosen = def_target;
                    if (try self.branchFrame(fiber, labels_base, chosen, &r.pos)) {
                        if (try self.popFrame(fiber)) |exit_val| return .{ .exited = exit_val };
                    } else {
                        fiber.frames.items[frame_idx].pc = r.pos;
                    }
                },
                0x0f => { // return
                    const fn_depth: u32 = @intCast(fiber.labels.items.len - labels_base - 1);
                    _ = try self.branchFrame(fiber, labels_base, fn_depth, &r.pos);
                    if (try self.popFrame(fiber)) |exit_val| return .{ .exited = exit_val };
                },
                0x10 => { // call
                    const target_idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    fiber.frames.items[frame_idx].pc = r.pos;
                    if (target_idx < self.mod.imports.len) {
                        if (try self.invokeHost(fiber, self.mod.imports[target_idx].host_fn, allow_block_host_wait)) |blocked| {
                            return .{ .blocked = blocked };
                        }
                    } else {
                        try self.pushFrame(fiber, target_idx);
                    }
                },
                0x11 => { // call_indirect
                    const expected_tidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const table_idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const elem_idx = asU32(try popVal(fiber));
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
                    fiber.frames.items[frame_idx].pc = r.pos;
                    if (fidx < self.mod.imports.len) {
                        if (try self.invokeHost(fiber, self.mod.imports[fidx].host_fn, allow_block_host_wait)) |blocked| {
                            return .{ .blocked = blocked };
                        }
                    } else {
                        try self.pushFrame(fiber, fidx);
                    }
                },

                // Parametric
                0x1a => {
                    _ = try popVal(fiber);
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0x1b => {
                    const c = asI32(try popVal(fiber));
                    const v2 = try popVal(fiber);
                    const v1 = try popVal(fiber);
                    try self.pushVal(fiber, if (c != 0) v1 else v2);
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0x1c => {
                    const n = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    r.pos += n;
                    const c = asI32(try popVal(fiber));
                    const v2 = try popVal(fiber);
                    const v1 = try popVal(fiber);
                    try self.pushVal(fiber, if (c != 0) v1 else v2);
                    fiber.frames.items[frame_idx].pc = r.pos;
                },

                // Variable
                0x20 => {
                    const idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const locals = fiber.locals_pool.items[locals_base..][0..locals_len];
                    try self.pushVal(fiber, locals[idx]);
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0x21 => {
                    const idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const locals = fiber.locals_pool.items[locals_base..][0..locals_len];
                    locals[idx] = try popVal(fiber);
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0x22 => {
                    const idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const v = try popVal(fiber);
                    const locals = fiber.locals_pool.items[locals_base..][0..locals_len];
                    locals[idx] = v;
                    try self.pushVal(fiber, v);
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0x23 => {
                    const idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    try self.pushVal(fiber, self.globals[idx]);
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0x24 => {
                    const idx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    self.globals[idx] = try popVal(fiber);
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0x25 => {
                    const tidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const elem_idx = asU32(try popVal(fiber));
                    const tab = self.tables[tidx];
                    if (elem_idx >= tab.len) return error.TableOutOfBounds;
                    try self.pushVal(fiber, tab[elem_idx]);
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0x26 => {
                    const tidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                    const val: u32 = @truncate(try popVal(fiber));
                    const elem_idx = asU32(try popVal(fiber));
                    const tab = self.tables[tidx];
                    if (elem_idx >= tab.len) return error.TableOutOfBounds;
                    tab[elem_idx] = val;
                    fiber.frames.items[frame_idx].pc = r.pos;
                },

                // Memory loads
                0x28 => { try self.pushVal(fiber, fromU32(try self.memLoad(u32, fiber, &r))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x29 => { try self.pushVal(fiber, try self.memLoad(u64, fiber, &r)); fiber.frames.items[frame_idx].pc = r.pos; },
                0x2a => { try self.pushVal(fiber, fromU32(try self.memLoad(u32, fiber, &r))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x2b => { try self.pushVal(fiber, try self.memLoad(u64, fiber, &r)); fiber.frames.items[frame_idx].pc = r.pos; },
                0x2c => { try self.pushVal(fiber, fromI32(@as(i32, try self.memLoad(i8, fiber, &r)))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x2d => { try self.pushVal(fiber, fromU32(@as(u32, try self.memLoad(u8, fiber, &r)))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x2e => { try self.pushVal(fiber, fromI32(@as(i32, try self.memLoad(i16, fiber, &r)))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x2f => { try self.pushVal(fiber, fromU32(@as(u32, try self.memLoad(u16, fiber, &r)))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x30 => { try self.pushVal(fiber, fromI64(@as(i64, try self.memLoad(i8, fiber, &r)))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x31 => { try self.pushVal(fiber, @as(u64, try self.memLoad(u8, fiber, &r))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x32 => { try self.pushVal(fiber, fromI64(@as(i64, try self.memLoad(i16, fiber, &r)))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x33 => { try self.pushVal(fiber, @as(u64, try self.memLoad(u16, fiber, &r))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x34 => { try self.pushVal(fiber, fromI64(@as(i64, try self.memLoad(i32, fiber, &r)))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x35 => { try self.pushVal(fiber, @as(u64, try self.memLoad(u32, fiber, &r))); fiber.frames.items[frame_idx].pc = r.pos; },

                // Memory stores
                0x36 => { try self.memStore(u32, fiber, &r, asU32(try popVal(fiber))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x37 => { try self.memStore(u64, fiber, &r, try popVal(fiber)); fiber.frames.items[frame_idx].pc = r.pos; },
                0x38 => { try self.memStore(u32, fiber, &r, asU32(try popVal(fiber))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x39 => { try self.memStore(u64, fiber, &r, try popVal(fiber)); fiber.frames.items[frame_idx].pc = r.pos; },
                0x3a => { try self.memStore(u8, fiber, &r, @truncate(try popVal(fiber))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x3b => { try self.memStore(u16, fiber, &r, @truncate(try popVal(fiber))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x3c => { try self.memStore(u8, fiber, &r, @truncate(try popVal(fiber))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x3d => { try self.memStore(u16, fiber, &r, @truncate(try popVal(fiber))); fiber.frames.items[frame_idx].pc = r.pos; },
                0x3e => { try self.memStore(u32, fiber, &r, @truncate(try popVal(fiber))); fiber.frames.items[frame_idx].pc = r.pos; },

                0x3f => {
                    _ = r.readByte() catch return error.UnexpectedDecodeFailure;
                    try self.pushVal(fiber, @intCast(self.memory.items.len / wasm_mod.page_size));
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0x40 => {
                    _ = r.readByte() catch return error.UnexpectedDecodeFailure;
                    const delta = asU32(try popVal(fiber));
                    const cur_pages: u32 = @intCast(self.memory.items.len / wasm_mod.page_size);
                    const max_allowed = if (self.mod.memory.?.max) |m| @min(m, self.options.max_memory_pages) else self.options.max_memory_pages;
                    const new_pages = std.math.add(u32, cur_pages, delta) catch {
                        try self.pushVal(fiber, fromI32(-1));
                        fiber.frames.items[frame_idx].pc = r.pos;
                        continue;
                    };
                    if (new_pages > max_allowed) {
                        try self.pushVal(fiber, fromI32(-1));
                        fiber.frames.items[frame_idx].pc = r.pos;
                        continue;
                    }
                    const old_len = self.memory.items.len;
                    const new_len = @as(usize, new_pages) * wasm_mod.page_size;
                    self.memory.resize(self.gpa, new_len) catch {
                        try self.pushVal(fiber, fromI32(-1));
                        fiber.frames.items[frame_idx].pc = r.pos;
                        continue;
                    };
                    @memset(self.memory.items[old_len..new_len], 0);
                    try self.pushVal(fiber, fromU32(cur_pages));
                    fiber.frames.items[frame_idx].pc = r.pos;
                },

                // Constants
                0x41 => { try self.pushVal(fiber, fromI32(r.readI32Leb() catch return error.UnexpectedDecodeFailure)); fiber.frames.items[frame_idx].pc = r.pos; },
                0x42 => { try self.pushVal(fiber, fromI64(r.readI64Leb() catch return error.UnexpectedDecodeFailure)); fiber.frames.items[frame_idx].pc = r.pos; },
                0x43 => { try self.pushVal(fiber, fromU32(r.readU32Le() catch return error.UnexpectedDecodeFailure)); fiber.frames.items[frame_idx].pc = r.pos; },
                0x44 => {
                    const s = r.take(8) catch return error.UnexpectedDecodeFailure;
                    try self.pushVal(fiber, std.mem.readInt(u64, s[0..8], .little));
                    fiber.frames.items[frame_idx].pc = r.pos;
                },

                // Numeric, conversions, sign-ext, reference, bulk ops
                0x45...0xc4 => {
                    try self.execNumeric(fiber, op);
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0xd0 => {
                    _ = r.readByte() catch return error.UnexpectedDecodeFailure;
                    try self.pushVal(fiber, null_ref);
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0xd1 => {
                    try self.pushVal(fiber, @intFromBool(@as(u32, @truncate(try popVal(fiber))) == null_ref));
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0xd2 => {
                    try self.pushVal(fiber, r.readU32Leb() catch return error.UnexpectedDecodeFailure);
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                0xfc => {
                    try self.execPrefixFc(fiber, &r);
                    fiber.frames.items[frame_idx].pc = r.pos;
                },
                else => return error.UnexpectedDecodeFailure,
            }
        }

        return .{ .exited = 0 };
    }

    fn execNumeric(self: *Instance, fiber: *Fiber, op: u8) TrapError!void {
        switch (op) {
            // i32 comparisons
            0x45 => try self.pushVal(fiber, @intFromBool(asU32(try popVal(fiber)) == 0)),
            0x46 => { const b = asU32(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a == b)); },
            0x47 => { const b = asU32(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a != b)); },
            0x48 => { const b = asI32(try popVal(fiber)); const a = asI32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a < b)); },
            0x49 => { const b = asU32(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a < b)); },
            0x4a => { const b = asI32(try popVal(fiber)); const a = asI32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a > b)); },
            0x4b => { const b = asU32(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a > b)); },
            0x4c => { const b = asI32(try popVal(fiber)); const a = asI32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a <= b)); },
            0x4d => { const b = asU32(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a <= b)); },
            0x4e => { const b = asI32(try popVal(fiber)); const a = asI32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a >= b)); },
            0x4f => { const b = asU32(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a >= b)); },

            // i64 comparisons
            0x50 => try self.pushVal(fiber, @intFromBool((try popVal(fiber)) == 0)),
            0x51 => { const b = try popVal(fiber); const a = try popVal(fiber); try self.pushVal(fiber, @intFromBool(a == b)); },
            0x52 => { const b = try popVal(fiber); const a = try popVal(fiber); try self.pushVal(fiber, @intFromBool(a != b)); },
            0x53 => { const b = asI64(try popVal(fiber)); const a = asI64(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a < b)); },
            0x54 => { const b = try popVal(fiber); const a = try popVal(fiber); try self.pushVal(fiber, @intFromBool(a < b)); },
            0x55 => { const b = asI64(try popVal(fiber)); const a = asI64(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a > b)); },
            0x56 => { const b = try popVal(fiber); const a = try popVal(fiber); try self.pushVal(fiber, @intFromBool(a > b)); },
            0x57 => { const b = asI64(try popVal(fiber)); const a = asI64(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a <= b)); },
            0x58 => { const b = try popVal(fiber); const a = try popVal(fiber); try self.pushVal(fiber, @intFromBool(a <= b)); },
            0x59 => { const b = asI64(try popVal(fiber)); const a = asI64(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a >= b)); },
            0x5a => { const b = try popVal(fiber); const a = try popVal(fiber); try self.pushVal(fiber, @intFromBool(a >= b)); },

            // f32 comparisons
            0x5b => { const b = asF32(try popVal(fiber)); const a = asF32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a == b)); },
            0x5c => { const b = asF32(try popVal(fiber)); const a = asF32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a != b)); },
            0x5d => { const b = asF32(try popVal(fiber)); const a = asF32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a < b)); },
            0x5e => { const b = asF32(try popVal(fiber)); const a = asF32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a > b)); },
            0x5f => { const b = asF32(try popVal(fiber)); const a = asF32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a <= b)); },
            0x60 => { const b = asF32(try popVal(fiber)); const a = asF32(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a >= b)); },

            // f64 comparisons
            0x61 => { const b = asF64(try popVal(fiber)); const a = asF64(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a == b)); },
            0x62 => { const b = asF64(try popVal(fiber)); const a = asF64(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a != b)); },
            0x63 => { const b = asF64(try popVal(fiber)); const a = asF64(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a < b)); },
            0x64 => { const b = asF64(try popVal(fiber)); const a = asF64(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a > b)); },
            0x65 => { const b = asF64(try popVal(fiber)); const a = asF64(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a <= b)); },
            0x66 => { const b = asF64(try popVal(fiber)); const a = asF64(try popVal(fiber)); try self.pushVal(fiber, @intFromBool(a >= b)); },

            // i32 numeric
            0x67 => try self.pushVal(fiber, @clz(asU32(try popVal(fiber)))),
            0x68 => try self.pushVal(fiber, @ctz(asU32(try popVal(fiber)))),
            0x69 => try self.pushVal(fiber, @popCount(asU32(try popVal(fiber)))),
            0x6a => { const b = asU32(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, fromU32(a +% b)); },
            0x6b => { const b = asU32(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, fromU32(a -% b)); },
            0x6c => { const b = asU32(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, fromU32(a *% b)); },
            0x6d => {
                const b = asI32(try popVal(fiber));
                const a = asI32(try popVal(fiber));
                if (b == 0) return error.DivisionByZero;
                if (a == std.math.minInt(i32) and b == -1) return error.IntegerOverflow;
                try self.pushVal(fiber, fromI32(@divTrunc(a, b)));
            },
            0x6e => {
                const b = asU32(try popVal(fiber));
                const a = asU32(try popVal(fiber));
                if (b == 0) return error.DivisionByZero;
                try self.pushVal(fiber, fromU32(a / b));
            },
            0x6f => {
                const b = asI32(try popVal(fiber));
                const a = asI32(try popVal(fiber));
                if (b == 0) return error.DivisionByZero;
                try self.pushVal(fiber, if (a == std.math.minInt(i32) and b == -1) 0 else fromI32(@rem(a, b)));
            },
            0x70 => {
                const b = asU32(try popVal(fiber));
                const a = asU32(try popVal(fiber));
                if (b == 0) return error.DivisionByZero;
                try self.pushVal(fiber, fromU32(a % b));
            },
            0x71 => { const b = asU32(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, fromU32(a & b)); },
            0x72 => { const b = asU32(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, fromU32(a | b)); },
            0x73 => { const b = asU32(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, fromU32(a ^ b)); },
            0x74 => { const b: u5 = @truncate(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, fromU32(a << b)); },
            0x75 => { const b: u5 = @truncate(try popVal(fiber)); const a = asI32(try popVal(fiber)); try self.pushVal(fiber, fromI32(a >> b)); },
            0x76 => { const b: u5 = @truncate(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, fromU32(a >> b)); },
            0x77 => { const b: u5 = @truncate(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, fromU32(std.math.rotl(u32, a, b))); },
            0x78 => { const b: u5 = @truncate(try popVal(fiber)); const a = asU32(try popVal(fiber)); try self.pushVal(fiber, fromU32(std.math.rotr(u32, a, b))); },

            // i64 numeric
            0x79 => try self.pushVal(fiber, @clz(try popVal(fiber))),
            0x7a => try self.pushVal(fiber, @ctz(try popVal(fiber))),
            0x7b => try self.pushVal(fiber, @popCount(try popVal(fiber))),
            0x7c => { const b = try popVal(fiber); const a = try popVal(fiber); try self.pushVal(fiber, a +% b); },
            0x7d => { const b = try popVal(fiber); const a = try popVal(fiber); try self.pushVal(fiber, a -% b); },
            0x7e => { const b = try popVal(fiber); const a = try popVal(fiber); try self.pushVal(fiber, a *% b); },
            0x7f => {
                const b = asI64(try popVal(fiber));
                const a = asI64(try popVal(fiber));
                if (b == 0) return error.DivisionByZero;
                if (a == std.math.minInt(i64) and b == -1) return error.IntegerOverflow;
                try self.pushVal(fiber, fromI64(@divTrunc(a, b)));
            },
            0x80 => {
                const b = try popVal(fiber);
                const a = try popVal(fiber);
                if (b == 0) return error.DivisionByZero;
                try self.pushVal(fiber, a / b);
            },
            0x81 => {
                const b = asI64(try popVal(fiber));
                const a = asI64(try popVal(fiber));
                if (b == 0) return error.DivisionByZero;
                try self.pushVal(fiber, if (a == std.math.minInt(i64) and b == -1) 0 else fromI64(@rem(a, b)));
            },
            0x82 => {
                const b = try popVal(fiber);
                const a = try popVal(fiber);
                if (b == 0) return error.DivisionByZero;
                try self.pushVal(fiber, a % b);
            },
            0x83 => { const b = try popVal(fiber); const a = try popVal(fiber); try self.pushVal(fiber, a & b); },
            0x84 => { const b = try popVal(fiber); const a = try popVal(fiber); try self.pushVal(fiber, a | b); },
            0x85 => { const b = try popVal(fiber); const a = try popVal(fiber); try self.pushVal(fiber, a ^ b); },
            0x86 => { const b: u6 = @truncate(try popVal(fiber)); const a = try popVal(fiber); try self.pushVal(fiber, a << b); },
            0x87 => { const b: u6 = @truncate(try popVal(fiber)); const a = asI64(try popVal(fiber)); try self.pushVal(fiber, fromI64(a >> b)); },
            0x88 => { const b: u6 = @truncate(try popVal(fiber)); const a = try popVal(fiber); try self.pushVal(fiber, a >> b); },
            0x89 => { const b: u6 = @truncate(try popVal(fiber)); const a = try popVal(fiber); try self.pushVal(fiber, std.math.rotl(u64, a, b)); },
            0x8a => { const b: u6 = @truncate(try popVal(fiber)); const a = try popVal(fiber); try self.pushVal(fiber, std.math.rotr(u64, a, b)); },

            // f32 numeric
            0x8b => try self.pushVal(fiber, fromF32(@abs(asF32(try popVal(fiber))))),
            0x8c => try self.pushVal(fiber, fromF32(-asF32(try popVal(fiber)))),
            0x8d => try self.pushVal(fiber, fromF32(@ceil(asF32(try popVal(fiber))))),
            0x8e => try self.pushVal(fiber, fromF32(@floor(asF32(try popVal(fiber))))),
            0x8f => try self.pushVal(fiber, fromF32(@trunc(asF32(try popVal(fiber))))),
            0x90 => try self.pushVal(fiber, fromF32(wasmNearest(f32, asF32(try popVal(fiber))))),
            0x91 => try self.pushVal(fiber, fromF32(@sqrt(asF32(try popVal(fiber))))),
            0x92 => { const b = asF32(try popVal(fiber)); const a = asF32(try popVal(fiber)); try self.pushVal(fiber, fromF32(a + b)); },
            0x93 => { const b = asF32(try popVal(fiber)); const a = asF32(try popVal(fiber)); try self.pushVal(fiber, fromF32(a - b)); },
            0x94 => { const b = asF32(try popVal(fiber)); const a = asF32(try popVal(fiber)); try self.pushVal(fiber, fromF32(a * b)); },
            0x95 => { const b = asF32(try popVal(fiber)); const a = asF32(try popVal(fiber)); try self.pushVal(fiber, fromF32(a / b)); },
            0x96 => { const b = asF32(try popVal(fiber)); const a = asF32(try popVal(fiber)); try self.pushVal(fiber, fromF32(wasmMin(f32, a, b))); },
            0x97 => { const b = asF32(try popVal(fiber)); const a = asF32(try popVal(fiber)); try self.pushVal(fiber, fromF32(wasmMax(f32, a, b))); },
            0x98 => { const b = asF32(try popVal(fiber)); const a = asF32(try popVal(fiber)); try self.pushVal(fiber, fromF32(std.math.copysign(a, b))); },

            // f64 numeric
            0x99 => try self.pushVal(fiber, fromF64(@abs(asF64(try popVal(fiber))))),
            0x9a => try self.pushVal(fiber, fromF64(-asF64(try popVal(fiber)))),
            0x9b => try self.pushVal(fiber, fromF64(@ceil(asF64(try popVal(fiber))))),
            0x9c => try self.pushVal(fiber, fromF64(@floor(asF64(try popVal(fiber))))),
            0x9d => try self.pushVal(fiber, fromF64(@trunc(asF64(try popVal(fiber))))),
            0x9e => try self.pushVal(fiber, fromF64(wasmNearest(f64, asF64(try popVal(fiber))))),
            0x9f => try self.pushVal(fiber, fromF64(@sqrt(asF64(try popVal(fiber))))),
            0xa0 => { const b = asF64(try popVal(fiber)); const a = asF64(try popVal(fiber)); try self.pushVal(fiber, fromF64(a + b)); },
            0xa1 => { const b = asF64(try popVal(fiber)); const a = asF64(try popVal(fiber)); try self.pushVal(fiber, fromF64(a - b)); },
            0xa2 => { const b = asF64(try popVal(fiber)); const a = asF64(try popVal(fiber)); try self.pushVal(fiber, fromF64(a * b)); },
            0xa3 => { const b = asF64(try popVal(fiber)); const a = asF64(try popVal(fiber)); try self.pushVal(fiber, fromF64(a / b)); },
            0xa4 => { const b = asF64(try popVal(fiber)); const a = asF64(try popVal(fiber)); try self.pushVal(fiber, fromF64(wasmMin(f64, a, b))); },
            0xa5 => { const b = asF64(try popVal(fiber)); const a = asF64(try popVal(fiber)); try self.pushVal(fiber, fromF64(wasmMax(f64, a, b))); },
            0xa6 => { const b = asF64(try popVal(fiber)); const a = asF64(try popVal(fiber)); try self.pushVal(fiber, fromF64(std.math.copysign(a, b))); },

            // Conversions
            0xa7 => try self.pushVal(fiber, fromU32(@truncate(try popVal(fiber)))),
            0xa8 => try self.pushVal(fiber, fromI32(try truncFloatToInt(i32, f32, asF32(try popVal(fiber))))),
            0xa9 => try self.pushVal(fiber, fromU32(try truncFloatToInt(u32, f32, asF32(try popVal(fiber))))),
            0xaa => try self.pushVal(fiber, fromI32(try truncFloatToInt(i32, f64, asF64(try popVal(fiber))))),
            0xab => try self.pushVal(fiber, fromU32(try truncFloatToInt(u32, f64, asF64(try popVal(fiber))))),
            0xac => try self.pushVal(fiber, fromI64(@as(i64, asI32(try popVal(fiber))))),
            0xad => try self.pushVal(fiber, @as(u64, asU32(try popVal(fiber)))),
            0xae => try self.pushVal(fiber, fromI64(try truncFloatToInt(i64, f32, asF32(try popVal(fiber))))),
            0xaf => try self.pushVal(fiber, try truncFloatToInt(u64, f32, asF32(try popVal(fiber)))),
            0xb0 => try self.pushVal(fiber, fromI64(try truncFloatToInt(i64, f64, asF64(try popVal(fiber))))),
            0xb1 => try self.pushVal(fiber, try truncFloatToInt(u64, f64, asF64(try popVal(fiber)))),
            0xb2 => try self.pushVal(fiber, fromF32(@floatFromInt(asI32(try popVal(fiber))))),
            0xb3 => try self.pushVal(fiber, fromF32(@floatFromInt(asU32(try popVal(fiber))))),
            0xb4 => try self.pushVal(fiber, fromF32(@floatFromInt(asI64(try popVal(fiber))))),
            0xb5 => try self.pushVal(fiber, fromF32(@floatFromInt(try popVal(fiber)))),
            0xb6 => try self.pushVal(fiber, fromF32(@floatCast(asF64(try popVal(fiber))))),
            0xb7 => try self.pushVal(fiber, fromF64(@floatFromInt(asI32(try popVal(fiber))))),
            0xb8 => try self.pushVal(fiber, fromF64(@floatFromInt(asU32(try popVal(fiber))))),
            0xb9 => try self.pushVal(fiber, fromF64(@floatFromInt(asI64(try popVal(fiber))))),
            0xba => try self.pushVal(fiber, fromF64(@floatFromInt(try popVal(fiber)))),
            0xbb => try self.pushVal(fiber, fromF64(@floatCast(asF32(try popVal(fiber))))),
            0xbc => try self.pushVal(fiber, fromU32(asU32(try popVal(fiber)))),
            0xbd => try self.pushVal(fiber, try popVal(fiber)),
            0xbe => try self.pushVal(fiber, fromU32(asU32(try popVal(fiber)))),
            0xbf => try self.pushVal(fiber, try popVal(fiber)),

            // Sign-extension ops
            0xc0 => try self.pushVal(fiber, fromI32(@as(i32, @as(i8, @truncate(asI32(try popVal(fiber))))))),
            0xc1 => try self.pushVal(fiber, fromI32(@as(i32, @as(i16, @truncate(asI32(try popVal(fiber))))))),
            0xc2 => try self.pushVal(fiber, fromI64(@as(i64, @as(i8, @truncate(asI64(try popVal(fiber))))))),
            0xc3 => try self.pushVal(fiber, fromI64(@as(i64, @as(i16, @truncate(asI64(try popVal(fiber))))))),
            0xc4 => try self.pushVal(fiber, fromI64(@as(i64, @as(i32, @truncate(asI64(try popVal(fiber))))))),
            else => return error.UnexpectedDecodeFailure,
        }
    }

    fn execPrefixFc(self: *Instance, fiber: *Fiber, r: *wasm_mod.Reader) TrapError!void {
        const sub = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
        switch (sub) {
            0 => try self.pushVal(fiber, fromI32(truncSatFloatToInt(i32, f32, asF32(try popVal(fiber))))),
            1 => try self.pushVal(fiber, fromU32(truncSatFloatToInt(u32, f32, asF32(try popVal(fiber))))),
            2 => try self.pushVal(fiber, fromI32(truncSatFloatToInt(i32, f64, asF64(try popVal(fiber))))),
            3 => try self.pushVal(fiber, fromU32(truncSatFloatToInt(u32, f64, asF64(try popVal(fiber))))),
            4 => try self.pushVal(fiber, fromI64(truncSatFloatToInt(i64, f32, asF32(try popVal(fiber))))),
            5 => try self.pushVal(fiber, truncSatFloatToInt(u64, f32, asF32(try popVal(fiber)))),
            6 => try self.pushVal(fiber, fromI64(truncSatFloatToInt(i64, f64, asF64(try popVal(fiber))))),
            7 => try self.pushVal(fiber, truncSatFloatToInt(u64, f64, asF64(try popVal(fiber)))),
            8 => { // memory.init
                const didx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                _ = r.readByte() catch return error.UnexpectedDecodeFailure;
                const len = asU32(try popVal(fiber));
                const src = asU32(try popVal(fiber));
                const dst = asU32(try popVal(fiber));
                const seg = if (self.dropped_data[didx]) &[_]u8{} else self.mod.data_segments[didx].bytes;
                if (@as(u64, src) + len > seg.len or @as(u64, dst) + len > self.memory.items.len) return error.MemoryOutOfBounds;
                if (len > 0) @memcpy(self.memory.items[dst..][0..len], seg[src..][0..len]);
            },
            9 => { // data.drop
                const didx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                self.dropped_data[didx] = true;
            },
            10 => { // memory.copy
                _ = r.readByte() catch return error.UnexpectedDecodeFailure;
                _ = r.readByte() catch return error.UnexpectedDecodeFailure;
                const len = asU32(try popVal(fiber));
                const src = asU32(try popVal(fiber));
                const dst = asU32(try popVal(fiber));
                if (@as(u64, src) + len > self.memory.items.len or @as(u64, dst) + len > self.memory.items.len) return error.MemoryOutOfBounds;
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
                const len = asU32(try popVal(fiber));
                const val: u8 = @truncate(try popVal(fiber));
                const dst = asU32(try popVal(fiber));
                if (@as(u64, dst) + len > self.memory.items.len) return error.MemoryOutOfBounds;
                if (len > 0) @memset(self.memory.items[dst..][0..len], val);
            },
            12 => { // table.init
                const eidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                const tidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                const len = asU32(try popVal(fiber));
                const src = asU32(try popVal(fiber));
                const dst = asU32(try popVal(fiber));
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
                const len = asU32(try popVal(fiber));
                const src = asU32(try popVal(fiber));
                const dst = asU32(try popVal(fiber));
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
                try self.pushVal(fiber, @intCast(self.tables[tidx].len));
            },
            17 => { // table.fill
                const tidx = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
                const len = asU32(try popVal(fiber));
                const val: u32 = @truncate(try popVal(fiber));
                const dst = asU32(try popVal(fiber));
                const tab = self.tables[tidx];
                if (@as(u64, dst) + len > tab.len) return error.TableOutOfBounds;
                if (len > 0) @memset(tab[dst..][0..len], val);
            },
            else => return error.UnexpectedDecodeFailure,
        }
    }

    fn pushFrame(self: *Instance, fiber: *Fiber, func_idx: u32) TrapError!void {
        if (fiber.frames.items.len >= self.options.max_call_depth) return error.CallStackExhausted;
        const body = &self.mod.functions[func_idx - @as(u32, @intCast(self.mod.imports.len))];
        const ft = self.mod.types[body.type_idx];
        const param_count = ft.params.len;
        const total_locals = param_count + body.total_non_param_locals;

        if (fiber.stack.items.len < param_count) return error.ValueStackUnderflow;
        const param_base = fiber.stack.items.len - param_count;

        const locals_base = fiber.locals_pool.items.len;
        try fiber.locals_pool.resize(self.gpa, locals_base + total_locals);
        @memcpy(fiber.locals_pool.items[locals_base..][0..param_count], fiber.stack.items[param_base..]);
        @memset(fiber.locals_pool.items[locals_base + param_count ..][0..body.total_non_param_locals], 0);
        fiber.stack.shrinkRetainingCapacity(param_base);

        const labels_base = fiber.labels.items.len;
        try fiber.labels.append(self.gpa, .{
            .kind = .function,
            .arity = @intCast(ft.results.len),
            .stack_height = fiber.stack.items.len,
            .continue_pc = 0,
            .end_pc = @intCast(body.code.len - 1),
        });

        try fiber.frames.append(self.gpa, .{
            .func_idx = func_idx,
            .pc = 0,
            .locals_base = locals_base,
            .locals_len = total_locals,
            .labels_base = labels_base,
        });
    }

    fn popFrame(self: *Instance, fiber: *Fiber) TrapError!?i64 {
        _ = self;
        const popped = fiber.frames.pop().?;
        fiber.locals_pool.shrinkRetainingCapacity(popped.locals_base);
        fiber.labels.shrinkRetainingCapacity(popped.labels_base);

        if (fiber.frames.items.len == 0) {
            if (fiber.entry_result_type) |rt| {
                const raw = try popVal(fiber);
                return switch (rt) {
                    .i32 => @as(i64, asI32(raw)),
                    .i64 => asI64(raw),
                    else => @bitCast(raw),
                };
            }
            return 0;
        }
        return null;
    }

    fn branchFrame(self: *Instance, fiber: *Fiber, labels_base: usize, depth: u32, pc: *usize) TrapError!bool {
        _ = self;
        const active_labels = fiber.labels.items.len - labels_base;
        if (depth >= active_labels) return error.UnexpectedDecodeFailure;
        const target_idx = fiber.labels.items.len - 1 - depth;
        const lbl = fiber.labels.items[target_idx];

        const arity = lbl.arity;
        if (fiber.stack.items.len < arity) return error.ValueStackUnderflow;
        const val_base = fiber.stack.items.len - arity;
        if (val_base != lbl.stack_height) {
            std.mem.copyForwards(Value, fiber.stack.items[lbl.stack_height..][0..arity], fiber.stack.items[val_base..][0..arity]);
        }
        fiber.stack.shrinkRetainingCapacity(lbl.stack_height + arity);

        switch (lbl.kind) {
            .loop => {
                fiber.labels.shrinkRetainingCapacity(target_idx + 1);
                pc.* = lbl.continue_pc;
                return false;
            },
            .function => {
                fiber.labels.shrinkRetainingCapacity(labels_base);
                return true;
            },
            .block, .if_block => {
                fiber.labels.shrinkRetainingCapacity(target_idx);
                pc.* = lbl.end_pc + 1;
                return false;
            },
        }
    }

    fn invokeHost(self: *Instance, fiber: *Fiber, f: exec_host.HostFn, allow_block: bool) TrapError!?BlockedCall {
        const mem = self.memory.items;
        switch (f) {
            .cap_count => {
                try self.pushVal(fiber, fromI32(self.host.capCount()));
            },
            .cap_info => {
                const out_ptr = asI32(try popVal(fiber));
                const cap_id = asI32(try popVal(fiber));
                try self.pushVal(fiber, fromI32(self.host.capInfo(mem, cap_id, out_ptr)));
            },
            .cap_port => {
                const out_cap = asI32(try popVal(fiber));
                const out_ptr = asI32(try popVal(fiber));
                const cap_id = asI32(try popVal(fiber));
                try self.pushVal(fiber, fromI32(self.host.capPort(mem, cap_id, out_ptr, out_cap)));
            },
            .submit => {
                const out_op_id_ptr = asI32(try popVal(fiber));
                const req_len = asI32(try popVal(fiber));
                const req_ptr = asI32(try popVal(fiber));
                const opcode = asI32(try popVal(fiber));
                const cap_id = asI32(try popVal(fiber));
                try self.pushVal(fiber, fromI32(self.host.submit(mem, cap_id, opcode, req_ptr, req_len, out_op_id_ptr)));
            },
            .poll => {
                const op_id = asI64(try popVal(fiber));
                const cap_id = asI32(try popVal(fiber));
                try self.pushVal(fiber, fromI32(self.host.poll(cap_id, op_id)));
            },
            .wait => {
                const out_meta_ptr = asI32(try popVal(fiber));
                const out_buf_cap = asI32(try popVal(fiber));
                const out_buf_ptr = asI32(try popVal(fiber));
                const timeout_ms = asI64(try popVal(fiber));
                const op_id = asI64(try popVal(fiber));
                const cap_id = asI32(try popVal(fiber));
                if (!allow_block) {
                    switch (self.host.tryWait(mem, cap_id, op_id, out_buf_ptr, out_buf_cap, out_meta_ptr)) {
                        .done => |rc| try self.pushVal(fiber, fromI32(rc)),
                        .pending => return .{ .wait = .{
                            .cap_id = cap_id,
                            .op_id = op_id,
                            .timeout_ms = timeout_ms,
                            .out_buf_ptr = out_buf_ptr,
                            .out_buf_cap = out_buf_cap,
                            .out_meta_ptr = out_meta_ptr,
                        } },
                    }
                } else {
                    try self.pushVal(fiber, fromI32(self.host.wait(mem, cap_id, op_id, timeout_ms, out_buf_ptr, out_buf_cap, out_meta_ptr)));
                }
            },
            .wait_any => {
                const out_op_id_ptr = asI32(try popVal(fiber));
                const timeout_ms = asI64(try popVal(fiber));
                const cap_id = asI32(try popVal(fiber));
                if (!allow_block) {
                    switch (self.host.tryWaitAny(mem, cap_id, out_op_id_ptr)) {
                        .done => |rc| try self.pushVal(fiber, fromI32(rc)),
                        .pending => return .{ .wait_any = .{
                            .cap_id = cap_id,
                            .timeout_ms = timeout_ms,
                            .out_op_id_ptr = out_op_id_ptr,
                        } },
                    }
                } else {
                    try self.pushVal(fiber, fromI32(self.host.waitAny(mem, cap_id, timeout_ms, out_op_id_ptr)));
                }
            },
            .abandon => {
                const op_id = asI64(try popVal(fiber));
                const cap_id = asI32(try popVal(fiber));
                try self.pushVal(fiber, fromI32(self.host.abandon(cap_id, op_id)));
            },
            .log => {
                const len = asI32(try popVal(fiber));
                const ptr = asI32(try popVal(fiber));
                try self.pushVal(fiber, fromI32(self.host.logMsg(mem, ptr, len)));
            },
        }
        return null;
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

    inline fn pushVal(self: *Instance, fiber: *Fiber, v: Value) TrapError!void {
        if (fiber.stack.items.len >= self.options.max_stack_values) return error.ValueStackOverflow;
        try fiber.stack.append(self.gpa, v);
    }

    inline fn popVal(fiber: *Fiber) TrapError!Value {
        if (fiber.stack.items.len == 0) return error.ValueStackUnderflow;
        return fiber.stack.pop().?;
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

    fn memLoad(self: *Instance, comptime T: type, fiber: *Fiber, r: *wasm_mod.Reader) TrapError!T {
        _ = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
        const offset = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
        const base = asU32(try popVal(fiber));
        const ea: u64 = @as(u64, base) + @as(u64, offset);
        const size = @sizeOf(T);
        if (ea + size > self.memory.items.len) return error.MemoryOutOfBounds;
        const idx: usize = @intCast(ea);
        return std.mem.readInt(T, self.memory.items[idx..][0..size], .little);
    }

    fn memStore(self: *Instance, comptime T: type, fiber: *Fiber, r: *wasm_mod.Reader, val: T) TrapError!void {
        _ = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
        const offset = r.readU32Leb() catch return error.UnexpectedDecodeFailure;
        const base = asU32(try popVal(fiber));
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
