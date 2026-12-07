//! Layer E — Deterministic Single-Threaded Go-Style Goroutine Scheduler & UTI v1 Engine.
//!
//! Implements M=1:N cooperative + fuel-preemptive goroutine scheduling over a
//! resumable Wasm `Instance`:
//!   * Lightweight `Goroutine`s sharing linear memory with isolated shadow stacks
//!     (`__stack_pointer` saved/restored across switches).
//!   * Fuel-quantum preemption (`quantum` Wasm instructions per turn) — tight
//!     loops cannot starve peer goroutines.
//!   * Go-style CSP channels (`capacity = 0` synchronous rendezvous OR buffered)
//!     with `close()` broadcast semantics and atomic single-winner `CHAN_SELECT`
//!     (including non-blocking `default`).
//!   * Non-blocking `YIELD`, `SLEEP` (deterministic virtual clock or real `Io`),
//!     `JOIN`, and automatic Go-style `error.Deadlock` detection when all
//!     goroutines are permanently asleep.
//!   * Exposes UTI v1 strictly through the standard `"cellaris"` Host ABI (`AsyncEndpoint`).
const std = @import("std");
const pal = @import("../pal/pal.zig");
const wire = @import("../protocols/core/wire.zig");
const outcome_mod = @import("../protocols/core/outcome.zig");
const uti = @import("../protocols/uti/v1.zig");
const exec_host = @import("host.zig");
const wasm_mod = @import("wasm/module.zig");
const wasm_vm = @import("wasm/vm.zig");

pub const SchedulerOptions = struct {
    /// Wasm instructions executed per goroutine turn before fuel preemption.
    quantum: u64 = 4096,
    max_goroutines: u32 = 256,
    max_channels: u32 = 256,
    max_pending_ops: u16 = 512,
    /// When true (default), `SLEEP` advances a deterministic virtual clock when
    /// no goroutines are runnable (zero flakiness, ready for bare-metal tests).
    /// Set false + pass `clock` (or hosted `io`) to use real wall-clock sleeps.
    virtual_clock: bool = true,
    clock: ?pal.Clock = null,
    io: if (pal.is_hosted) ?std.Io else void = if (pal.is_hosted) null else {},
    /// Optional cooperative/preemptive stop signal set by the kernel on `UPI.STOP`.
    stop_flag: ?*const std.atomic.Value(bool) = null,
};

pub const StepResult = union(enum) {
    /// One goroutine quantum executed (or timers/waiters made progress).
    progressed,
    /// No runnable goroutines right now, but a timer will fire after `ms`.
    idle_timer_ms: u64,
    /// No runnable goroutines right now; waiting on external capability (UConI, UPI, UNI).
    idle_external,
    /// Main goroutine (`_start`) exited cleanly.
    exited: RunStats,
};

pub const RunStats = struct {
    exit_code: i32,
    instructions_executed: u64,
    fuel_remaining: u64,
    goroutines_spawned: u32,
    context_switches: u64,
};

pub const ScheduleError = wasm_vm.TrapError || error{
    Deadlock,
    GoroutineTrapped,
    Stopped,
};

const OpState = enum {
    free,
    pending,
    completed,
    failed,
    abandoned,
};

const OpSlot = struct {
    state: OpState = .free,
    id: wire.OperationId = 0,
    reported: bool = false,
    done_seq: u64 = 0,
    code: wire.ErrorCode = .internal_error,
    payload: []u8 = &.{},
    is_yield: bool = false,
};

const GoroutineState = enum {
    runnable,
    blocked,
    exited,
    trapped,
};

const Goroutine = struct {
    id: uti.GoroutineId,
    state: GoroutineState,
    fiber: wasm_vm.Fiber,
    stack_region: ?wasm_vm.StackRegion = null,
    blocked: ?wasm_vm.BlockedCall = null,
    exit_value: i64 = 0,
    join_waiters: std.ArrayListUnmanaged(wire.OperationId) = .empty,

    fn deinit(self: *Goroutine, gpa: std.mem.Allocator) void {
        self.fiber.deinit(gpa);
        self.join_waiters.deinit(gpa);
    }
};

const TimerEntry = struct {
    op_id: wire.OperationId,
    wake_at_ms: u64,
};

const SelectGroup = struct {
    op_id: wire.OperationId,
    fired: bool = false,
    arm_count: u8,
    arms: [uti.max_select_arms]struct {
        chan_idx: u32,
        kind: uti.SelectArmKind,
    } = undefined,
};

const ChanWaiter = struct {
    op_id: wire.OperationId,
    data: []u8 = &.{},
    select_group: ?*SelectGroup = null,
    arm_index: u8 = 0,
};

const Channel = struct {
    used: bool = false,
    generation: u48 = 1,
    capacity: u32 = 0,
    closed: bool = false,
    buffer: std.ArrayListUnmanaged([]u8) = .empty,
    send_waiters: std.ArrayListUnmanaged(ChanWaiter) = .empty,
    recv_waiters: std.ArrayListUnmanaged(ChanWaiter) = .empty,

    fn deinit(self: *Channel, gpa: std.mem.Allocator) void {
        for (self.buffer.items) |msg| gpa.free(msg);
        self.buffer.deinit(gpa);
        for (self.send_waiters.items) |w| if (w.data.len > 0) gpa.free(w.data);
        self.send_waiters.deinit(gpa);
        self.recv_waiters.deinit(gpa);
    }
};

pub const Scheduler = struct {
    gpa: std.mem.Allocator,
    inst: *wasm_vm.Instance,
    host: *exec_host.Host,
    options: SchedulerOptions,

    ops: []OpSlot,
    next_op_seq: u64 = 1,
    done_counter: u64 = 0,

    goroutines: std.ArrayListUnmanaged(Goroutine) = .empty,
    run_queue: std.ArrayListUnmanaged(uti.GoroutineId) = .empty,
    timers: std.ArrayListUnmanaged(TimerEntry) = .empty,
    channels: []Channel,
    select_groups: std.ArrayListUnmanaged(*SelectGroup) = .empty,

    current_gid: uti.GoroutineId = 0,
    next_gid: uti.GoroutineId = 2,
    goroutines_spawned: u32 = 0,
    virtual_now_ms: u64 = 0,
    select_rr: u32 = 0,
    context_switches: u64 = 0,
    uti_cap_id: i32 = 0,

    pub fn init(
        gpa: std.mem.Allocator,
        inst: *wasm_vm.Instance,
        host: *exec_host.Host,
        options: SchedulerOptions,
    ) !*Scheduler {
        const s = try gpa.create(Scheduler);
        errdefer gpa.destroy(s);

        const ops = try gpa.alloc(OpSlot, options.max_pending_ops);
        errdefer gpa.free(ops);
        @memset(ops, .{});

        const channels = try gpa.alloc(Channel, options.max_channels);
        errdefer gpa.free(channels);
        @memset(channels, .{});

        s.* = .{
            .gpa = gpa,
            .inst = inst,
            .host = host,
            .options = options,
            .ops = ops,
            .channels = channels,
        };

        // Grant the UTI v1 capability backed by this scheduler!
        const cap_id = try host.grantCapability(.{
            .interface = uti.interface_id,
            .interface_version = uti.version,
            .target = .{ .async_local = s.asyncEndpoint() },
        });
        s.uti_cap_id = @intCast(cap_id);
        return s;
    }

    pub fn deinit(self: *Scheduler) void {
        for (self.goroutines.items) |*g| g.deinit(self.gpa);
        self.goroutines.deinit(self.gpa);
        self.run_queue.deinit(self.gpa);
        self.timers.deinit(self.gpa);
        for (self.channels) |*ch| ch.deinit(self.gpa);
        self.gpa.free(self.channels);
        for (self.select_groups.items) |sg| self.gpa.destroy(sg);
        self.select_groups.deinit(self.gpa);
        for (self.ops) |*op| {
            if (op.payload.len > 0) self.gpa.free(op.payload);
        }
        self.gpa.free(self.ops);
        self.gpa.destroy(self);
    }

    pub fn asyncEndpoint(self: *Scheduler) exec_host.AsyncEndpoint {
        return .{
            .ctx = self,
            .gpa = self.gpa,
            .submitFn = submitCallback,
            .pollFn = pollCallback,
            .tryWaitFn = tryWaitCallback,
            .tryWaitAnyFn = tryWaitAnyCallback,
            .abandonFn = abandonCallback,
        };
    }

    /// Initializes goroutine 1 (`_start`) without blocking. Use `stepOnce()` to
    /// drive the scheduler incrementally (used by the unified single-loop Kernel).
    pub fn startMain(self: *Scheduler) ScheduleError!void {
        const start_idx = self.inst.mod.findExport("_start", .func) orelse return error.ExportNotFound;
        const ft = self.inst.mod.funcType(start_idx) orelse return error.ExportNotFound;
        if (ft.params.len != 0 or ft.results.len > 1) return error.InvalidArguments;

        const main_fiber = try self.inst.createFiber(start_idx, &.{}, self.inst.currentSp());
        try self.goroutines.append(self.gpa, .{
            .id = 1,
            .state = .runnable,
            .fiber = main_fiber,
        });
        self.goroutines_spawned = 1;
        try self.run_queue.append(self.gpa, 1);
    }

    fn currentNowMs(self: *const Scheduler) u64 {
        if (!self.options.virtual_clock) {
            if (self.options.clock) |clk| return clk.nowMs();
        }
        return self.virtual_now_ms;
    }

    /// Executes at most ONE goroutine fuel quantum (non-blocking).
    pub fn stepOnce(self: *Scheduler) ScheduleError!StepResult {
        if (self.options.stop_flag) |flag| {
            if (flag.load(.acquire)) return error.Stopped;
        }
        self.fireDueTimers();
        try self.wakeBlockedGoroutines();

        if (self.goroutines.items.len == 0) return error.Deadlock;
        const main_g = &self.goroutines.items[0];
        if (main_g.state == .exited) {
            return .{ .exited = .{
                .exit_code = @truncate(main_g.exit_value),
                .instructions_executed = self.inst.instructions_executed,
                .fuel_remaining = self.inst.fuel_remaining orelse 0,
                .goroutines_spawned = self.goroutines_spawned,
                .context_switches = self.context_switches,
            } };
        }

        if (self.run_queue.items.len == 0) {
            if (self.earliestTimer()) |wake_ms| {
                const now = self.currentNowMs();
                const has_real_sleeper = self.options.clock != null or
                    (if (comptime pal.is_hosted) self.options.io != null else false);
                if (self.options.virtual_clock or !has_real_sleeper) {
                    if (wake_ms > self.virtual_now_ms) self.virtual_now_ms = wake_ms;
                    self.fireDueTimers();
                    try self.wakeBlockedGoroutines();
                    return .progressed;
                }
                const wait_ms = if (wake_ms > now) wake_ms - now else 0;
                if (wait_ms == 0) {
                    self.fireDueTimers();
                    try self.wakeBlockedGoroutines();
                    return .progressed;
                }
                return .{ .idle_timer_ms = wait_ms };
            }

            if (self.hasExternalBlockedWaiter()) {
                return .idle_external;
            }

            // All goroutines are permanently asleep -> Go-style deadlock detection!
            return error.Deadlock;
        }

        const gid = self.run_queue.orderedRemove(0);
        const g_idx = self.findGoroutineIndex(gid) orelse return .progressed;
        if (self.goroutines.items[g_idx].state != .runnable) return .progressed;

        self.current_gid = gid;
        self.context_switches += 1;

        var fiber = self.goroutines.items[g_idx].fiber;
        self.goroutines.items[g_idx].fiber = .{};

        const step_res = self.inst.step(&fiber, self.options.quantum, false);
        self.goroutines.items[g_idx].fiber = fiber;
        self.current_gid = 0;

        const outcome = step_res catch |err| {
            self.goroutines.items[g_idx].state = .trapped;
            if (gid == 1) return err;
            return error.GoroutineTrapped;
        };

        switch (outcome) {
            .yielded => {
                self.goroutines.items[g_idx].state = .runnable;
                try self.run_queue.append(self.gpa, gid);
            },
            .blocked => |blk| {
                self.goroutines.items[g_idx].state = .blocked;
                self.goroutines.items[g_idx].blocked = blk;
                // If this was a cooperative UTI.YIELD, complete it immediately
                // AFTER parking so other runnable goroutines run first!
                if (blk == .wait and blk.wait.cap_id == self.uti_cap_id) {
                    const op_id: wire.OperationId = @bitCast(blk.wait.op_id);
                    if (self.lookupOp(op_id)) |slot| {
                        if (slot.is_yield and slot.state == .pending) {
                            self.completeOp(slot, &.{});
                        }
                    }
                }
            },
            .exited => |exit_val| {
                self.onGoroutineExited(g_idx, exit_val);
            },
        }
        return .progressed;
    }

    /// Runs `_start` as goroutine 1 (`main`) until it exits, traps, or deadlocks.
    pub fn runStart(self: *Scheduler) ScheduleError!RunStats {
        try self.startMain();
        while (true) {
            switch (try self.stepOnce()) {
                .progressed => {},
                .exited => |stats| return stats,
                .idle_timer_ms => |wait_ms| {
                    if (self.options.clock) |clk| {
                        clk.idleWait(wait_ms);
                    } else if (comptime pal.is_hosted) {
                        if (self.options.io) |io| {
                            const sleep_ms = if (wait_ms == 0) 1 else wait_ms;
                            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(@intCast(sleep_ms)), .awake) catch {};
                            self.virtual_now_ms += sleep_ms;
                        }
                    }
                },
                .idle_external => {
                    if (self.options.clock) |clk| {
                        clk.idleWait(1);
                    } else if (comptime pal.is_hosted) {
                        if (self.options.io) |io| {
                            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
                        }
                    }
                },
            }
        }
    }

    fn findGoroutineIndex(self: *const Scheduler, gid: uti.GoroutineId) ?usize {
        if (gid == 0) return null;
        if (gid == 1 and self.goroutines.items.len > 0 and self.goroutines.items[0].id == 1) return 0;
        for (self.goroutines.items, 0..) |g, i| {
            if (g.id == gid) return i;
        }
        return null;
    }

    fn onGoroutineExited(self: *Scheduler, g_idx: usize, exit_val: i64) void {
        const g = &self.goroutines.items[g_idx];
        g.state = .exited;
        g.exit_value = exit_val;
        // Release fiber buffers immediately so long-lived servers don't accumulate memory.
        g.fiber.deinit(self.gpa);
        g.fiber = .{};
        if (g.stack_region) |reg| {
            self.inst.freeGoroutineStack(reg);
            g.stack_region = null;
        }
        // Wake all JOIN waiters with `exit_val`
        var enc_buf: [16]u8 = undefined;
        const payload = uti.encodeResult(.{ .join = exit_val }, &enc_buf) catch unreachable;
        for (g.join_waiters.items) |op_id| {
            if (self.lookupOp(op_id)) |slot| {
                if (slot.state == .pending) {
                    self.completeOp(slot, payload);
                }
            }
        }
        g.join_waiters.clearRetainingCapacity();
    }

    fn earliestTimer(self: *const Scheduler) ?u64 {
        var best: ?u64 = null;
        for (self.timers.items) |t| {
            if (best == null or t.wake_at_ms < best.?) best = t.wake_at_ms;
        }
        return best;
    }

    fn fireDueTimers(self: *Scheduler) void {
        const now = self.currentNowMs();
        var i: usize = 0;
        while (i < self.timers.items.len) {
            const t = self.timers.items[i];
            if (t.wake_at_ms <= now) {
                _ = self.timers.swapRemove(i);
                if (self.lookupOp(t.op_id)) |slot| {
                    if (slot.state == .pending) self.completeOp(slot, &.{});
                }
            } else {
                i += 1;
            }
        }
    }

    fn hasExternalBlockedWaiter(self: *const Scheduler) bool {
        for (self.goroutines.items) |g| {
            if (g.state != .blocked) continue;
            const blk = g.blocked orelse continue;
            const cap_id = switch (blk) {
                .wait => |w| w.cap_id,
                .wait_any => |w| w.cap_id,
            };
            if (cap_id != self.uti_cap_id) return true;
        }
        return false;
    }

    fn wakeBlockedGoroutines(self: *Scheduler) wasm_vm.TrapError!void {
        const mem = self.inst.memory.items;
        for (self.goroutines.items) |*g| {
            if (g.state != .blocked) continue;
            const blk = g.blocked orelse continue;
            const status = switch (blk) {
                .wait => |w| self.host.tryWait(mem, w.cap_id, w.op_id, w.out_buf_ptr, w.out_buf_cap, w.out_meta_ptr),
                .wait_any => |w| self.host.tryWaitAny(mem, w.cap_id, w.out_op_id_ptr),
            };
            switch (status) {
                .pending => {},
                .done => |rc| {
                    try g.fiber.pushResult(self.gpa, self.inst.options.max_stack_values, wasm_vm.fromI32(rc));
                    g.state = .runnable;
                    g.blocked = null;
                    try self.run_queue.append(self.gpa, g.id);
                },
            }
        }
    }

    // -------------------------------------------------------------------------
    // UTI AsyncEndpoint callbacks
    // -------------------------------------------------------------------------

    fn submitCallback(ctx: *anyopaque, opcode: u16, payload: []const u8) outcome_mod.SubmitError!wire.OperationId {
        const self: *Scheduler = @ptrCast(@alignCast(ctx));
        return self.handleSubmit(opcode, payload);
    }

    fn pollCallback(ctx: *anyopaque, id: wire.OperationId) ?exec_host.PollState {
        const self: *Scheduler = @ptrCast(@alignCast(ctx));
        const slot = self.lookupOp(id) orelse return null;
        return switch (slot.state) {
            .free => null,
            .pending => .accepted,
            .completed => .completed,
            .failed => .failed,
            .abandoned => .cancelled,
        };
    }

    fn tryWaitCallback(ctx: *anyopaque, id: wire.OperationId) exec_host.TryWaitResult {
        const self: *Scheduler = @ptrCast(@alignCast(ctx));
        const slot = self.lookupOp(id) orelse return .{ .err = .unknown_operation };
        switch (slot.state) {
            .pending => return .pending,
            .completed => {
                const outcome: outcome_mod.Outcome = .{ .completed = .{ .payload = slot.payload } };
                slot.payload = &.{};
                slot.* = .{};
                return .{ .ready = outcome };
            },
            .failed => {
                const outcome: outcome_mod.Outcome = .{ .failed = .{ .code = slot.code, .accepted = true } };
                slot.* = .{};
                return .{ .ready = outcome };
            },
            .free, .abandoned => return .{ .err = .unknown_operation },
        }
    }

    fn tryWaitAnyCallback(ctx: *anyopaque) exec_host.TryWaitAnyResult {
        const self: *Scheduler = @ptrCast(@alignCast(ctx));
        var best: ?*OpSlot = null;
        var any_live = false;
        for (self.ops) |*s| {
            if (s.state == .free or s.state == .abandoned or s.reported) continue;
            any_live = true;
            if ((s.state == .completed or s.state == .failed) and (best == null or s.done_seq < best.?.done_seq)) {
                best = s;
            }
        }
        if (best) |s| {
            s.reported = true;
            return .{ .ready = s.id };
        }
        return if (any_live) .pending else .{ .err = .no_operations };
    }

    fn abandonCallback(ctx: *anyopaque, id: wire.OperationId) void {
        const self: *Scheduler = @ptrCast(@alignCast(ctx));
        const slot = self.lookupOp(id) orelse return;
        if (slot.payload.len > 0) self.gpa.free(slot.payload);
        slot.* = .{};
    }

    // -------------------------------------------------------------------------
    // UTI Operation Handlers
    // -------------------------------------------------------------------------

    fn allocOp(self: *Scheduler) outcome_mod.SubmitError!*OpSlot {
        const idx = for (self.ops, 0..) |s, i| {
            if (s.state == .free) break i;
        } else return error.TooManyOutstanding;
        const id: wire.OperationId = (self.next_op_seq << 16) | idx;
        self.next_op_seq += 1;
        self.ops[idx] = .{ .state = .pending, .id = id };
        return &self.ops[idx];
    }

    fn lookupOp(self: *Scheduler, id: wire.OperationId) ?*OpSlot {
        const idx: usize = @intCast(id & 0xffff);
        if (idx >= self.ops.len) return null;
        const slot = &self.ops[idx];
        if (slot.state == .free or slot.id != id) return null;
        return slot;
    }

    fn completeOp(self: *Scheduler, slot: *OpSlot, payload: []const u8) void {
        const owned: []u8 = if (payload.len > 0)
            self.gpa.dupe(u8, payload) catch {
                self.failOp(slot, .resource_exhausted);
                return;
            }
        else
            &.{};
        self.done_counter += 1;
        slot.payload = owned;
        slot.state = .completed;
        slot.done_seq = self.done_counter;
    }

    fn failOp(self: *Scheduler, slot: *OpSlot, code: wire.ErrorCode) void {
        self.done_counter += 1;
        slot.code = code;
        slot.state = .failed;
        slot.done_seq = self.done_counter;
    }

    fn handleSubmit(self: *Scheduler, opcode: u16, payload: []const u8) outcome_mod.SubmitError!wire.OperationId {
        if (payload.len > wire.max_payload_len) return error.PayloadTooLarge;
        const slot = try self.allocOp();
        const op_id = slot.id;

        const req = uti.decodeRequest(opcode, payload) catch |err| {
            self.failOp(slot, uti.errorCode(err));
            return op_id;
        };

        var out_buf: [64]u8 = undefined;
        switch (req) {
            .spawn => |r| {
                // Find a recyclable exited slot if table is full (never slot 0 = main).
                var reuse_idx: ?usize = null;
                if (self.goroutines.items.len >= self.options.max_goroutines) {
                    for (self.goroutines.items[1..], 1..) |g, i| {
                        if (g.state == .exited and g.join_waiters.items.len == 0) {
                            reuse_idx = i;
                            break;
                        }
                    }
                    if (reuse_idx == null) {
                        self.failOp(slot, .resource_exhausted);
                        return op_id;
                    }
                }
                const func_idx = self.inst.resolveSpawnTarget(r.func_ref) orelse {
                    self.failOp(slot, .invalid_argument);
                    return op_id;
                };
                const stack_reg: ?wasm_vm.StackRegion = if (self.inst.sp_global_idx != null) blk: {
                    const stack_size = if (r.stack_size == 0) uti.default_stack_size else r.stack_size;
                    break :blk self.inst.allocGoroutineStack(stack_size) catch {
                        self.failOp(slot, .resource_exhausted);
                        return op_id;
                    };
                } else null;
                const saved_sp: ?u32 = if (stack_reg) |sr| sr.topSp() else null;
                const fiber = self.inst.createFiber(func_idx, &.{r.arg}, saved_sp) catch {
                    if (stack_reg) |sr| self.inst.freeGoroutineStack(sr);
                    self.failOp(slot, .internal_error);
                    return op_id;
                };
                const new_gid = self.next_gid;
                self.next_gid += 1;
                const new_g: Goroutine = .{
                    .id = new_gid,
                    .state = .runnable,
                    .fiber = fiber,
                    .stack_region = stack_reg,
                };
                if (reuse_idx) |ri| {
                    self.goroutines.items[ri].deinit(self.gpa);
                    self.goroutines.items[ri] = new_g;
                } else {
                    self.goroutines.append(self.gpa, new_g) catch {
                        var tmp = new_g;
                        tmp.deinit(self.gpa);
                        if (stack_reg) |sr| self.inst.freeGoroutineStack(sr);
                        self.failOp(slot, .resource_exhausted);
                        return op_id;
                    };
                }
                self.run_queue.append(self.gpa, new_gid) catch {
                    self.failOp(slot, .resource_exhausted);
                    return op_id;
                };
                self.goroutines_spawned += 1;
                const enc = uti.encodeResult(.{ .spawn = new_gid }, &out_buf) catch unreachable;
                self.completeOp(slot, enc);
            },
            .yield => {
                // Remains pending until the caller parks via `cellaris.wait`, forcing a reschedule.
                slot.is_yield = true;
            },
            .sleep => |r| {
                if (r.duration_ms == 0) {
                    slot.is_yield = true;
                } else {
                    const wake_at = self.currentNowMs() +| r.duration_ms;
                    self.timers.append(self.gpa, .{ .op_id = op_id, .wake_at_ms = wake_at }) catch {
                        self.failOp(slot, .resource_exhausted);
                        return op_id;
                    };
                }
            },
            .join => |r| {
                const target_idx = self.findGoroutineIndex(r.gid) orelse {
                    self.failOp(slot, .invalid_argument);
                    return op_id;
                };
                if (r.gid == self.current_gid) {
                    self.failOp(slot, .invalid_argument);
                    return op_id;
                }
                const target = &self.goroutines.items[target_idx];
                if (target.state == .exited) {
                    const enc = uti.encodeResult(.{ .join = target.exit_value }, &out_buf) catch unreachable;
                    self.completeOp(slot, enc);
                } else if (target.state == .trapped) {
                    self.failOp(slot, .internal_error);
                } else {
                    target.join_waiters.append(self.gpa, op_id) catch {
                        self.failOp(slot, .resource_exhausted);
                        return op_id;
                    };
                }
            },
            .self_id => {
                const enc = uti.encodeResult(.{ .self_id = self.current_gid }, &out_buf) catch unreachable;
                self.completeOp(slot, enc);
            },
            .chan_create => |r| {
                const idx = for (self.channels, 0..) |ch, i| {
                    if (!ch.used) break i;
                } else {
                    self.failOp(slot, .resource_exhausted);
                    return op_id;
                };
                const ch = &self.channels[idx];
                ch.used = true;
                ch.capacity = r.capacity;
                ch.closed = false;
                const raw_h: u64 = (@as(u64, ch.generation) << 16) | @as(u64, @intCast(idx + 1));
                const enc = uti.encodeResult(.{ .chan_create = @enumFromInt(raw_h) }, &out_buf) catch unreachable;
                self.completeOp(slot, enc);
            },
            .chan_send => |r| {
                const ch = self.lookupChan(r.handle) orelse {
                    self.failOp(slot, .invalid_handle);
                    return op_id;
                };
                self.doChanSend(ch, slot, r.data);
            },
            .chan_recv => |r| {
                const ch = self.lookupChan(r.handle) orelse {
                    self.failOp(slot, .invalid_handle);
                    return op_id;
                };
                self.doChanRecv(ch, slot);
            },
            .chan_close => |r| {
                const ch = self.lookupChan(r.handle) orelse {
                    self.failOp(slot, .invalid_handle);
                    return op_id;
                };
                self.doChanClose(ch, slot);
            },
            .chan_select => |r| {
                self.doChanSelect(&r, slot);
            },
        }
        return op_id;
    }

    // -------------------------------------------------------------------------
    // CSP Channel & Select Implementation (Go Semantics)
    // -------------------------------------------------------------------------

    fn lookupChan(self: *Scheduler, handle: uti.ChanHandle) ?*Channel {
        const raw = @intFromEnum(handle);
        if (raw == 0) return null;
        const idx_1: u16 = @intCast(raw & 0xffff);
        if (idx_1 == 0 or idx_1 > self.channels.len) return null;
        const ch = &self.channels[idx_1 - 1];
        if (!ch.used) return null;
        const gen: u48 = @intCast(raw >> 16);
        if (ch.generation != gen) return null;
        return ch;
    }

    fn chanIndex(self: *const Scheduler, ch: *const Channel) u32 {
        const base = @intFromPtr(self.channels.ptr);
        const cur = @intFromPtr(ch);
        return @intCast((cur - base) / @sizeOf(Channel));
    }

    fn popLiveRecvWaiter(self: *Scheduler, ch: *Channel) ?ChanWaiter {
        while (ch.recv_waiters.items.len > 0) {
            const w = ch.recv_waiters.orderedRemove(0);
            if (w.select_group) |sg| {
                if (sg.fired) continue;
            }
            const slot = self.lookupOp(w.op_id) orelse continue;
            if (slot.state != .pending) continue;
            return w;
        }
        return null;
    }

    fn popLiveSendWaiter(self: *Scheduler, ch: *Channel) ?ChanWaiter {
        while (ch.send_waiters.items.len > 0) {
            const w = ch.send_waiters.orderedRemove(0);
            if (w.select_group) |sg| {
                if (sg.fired) {
                    if (w.data.len > 0) self.gpa.free(w.data);
                    continue;
                }
            }
            const slot = self.lookupOp(w.op_id) orelse {
                if (w.data.len > 0) self.gpa.free(w.data);
                continue;
            };
            if (slot.state != .pending) {
                if (w.data.len > 0) self.gpa.free(w.data);
                continue;
            }
            return w;
        }
        return null;
    }

    fn completeRecvWaiter(self: *Scheduler, w: ChanWaiter, closed: bool, data: []const u8) void {
        var enc_buf: [uti.max_chan_msg_len + 16]u8 = undefined;
        if (w.select_group) |sg| {
            const op_id = sg.op_id;
            sg.fired = true;
            self.cleanupSelectGroup(sg);
            if (self.lookupOp(op_id)) |slot| {
                const enc = uti.encodeResult(.{ .chan_select = .{
                    .selected_arm = w.arm_index,
                    .closed = closed,
                    .data = data,
                } }, &enc_buf) catch {
                    self.failOp(slot, .internal_error);
                    return;
                };
                self.completeOp(slot, enc);
            }
        } else {
            if (self.lookupOp(w.op_id)) |slot| {
                const enc = uti.encodeResult(.{ .chan_recv = .{
                    .closed = closed,
                    .data = data,
                } }, &enc_buf) catch {
                    self.failOp(slot, .internal_error);
                    return;
                };
                self.completeOp(slot, enc);
            }
        }
    }

    fn completeSendWaiter(self: *Scheduler, w: ChanWaiter, err_code: ?wire.ErrorCode) void {
        var enc_buf: [16]u8 = undefined;
        if (w.select_group) |sg| {
            const op_id = sg.op_id;
            sg.fired = true;
            self.cleanupSelectGroup(sg);
            if (self.lookupOp(op_id)) |slot| {
                if (err_code) |ec| {
                    self.failOp(slot, ec);
                } else {
                    const enc = uti.encodeResult(.{ .chan_select = .{
                        .selected_arm = w.arm_index,
                        .closed = false,
                        .data = &.{},
                    } }, &enc_buf) catch unreachable;
                    self.completeOp(slot, enc);
                }
            }
        } else {
            if (self.lookupOp(w.op_id)) |slot| {
                if (err_code) |ec| self.failOp(slot, ec) else self.completeOp(slot, &.{});
            }
        }
    }

    fn cleanupSelectGroup(self: *Scheduler, sg: *SelectGroup) void {
        for (sg.arms[0..sg.arm_count]) |arm| {
            const ch = &self.channels[arm.chan_idx];
            if (arm.kind == .recv) {
                var i: usize = 0;
                while (i < ch.recv_waiters.items.len) {
                    if (ch.recv_waiters.items[i].select_group == sg) {
                        _ = ch.recv_waiters.orderedRemove(i);
                    } else {
                        i += 1;
                    }
                }
            } else {
                var i: usize = 0;
                while (i < ch.send_waiters.items.len) {
                    if (ch.send_waiters.items[i].select_group == sg) {
                        const removed = ch.send_waiters.orderedRemove(i);
                        if (removed.data.len > 0) self.gpa.free(removed.data);
                    } else {
                        i += 1;
                    }
                }
            }
        }
        for (self.select_groups.items, 0..) |item, idx| {
            if (item == sg) {
                _ = self.select_groups.swapRemove(idx);
                break;
            }
        }
        self.gpa.destroy(sg);
    }

    fn doChanSend(self: *Scheduler, ch: *Channel, slot: *OpSlot, data: []const u8) void {
        if (ch.closed) {
            self.failOp(slot, .channel_closed);
            return;
        }
        // 1. Direct handoff to a waiting receiver (unbuffered rendezvous or empty buffered)!
        if (self.popLiveRecvWaiter(ch)) |rw| {
            self.completeRecvWaiter(rw, false, data);
            self.completeOp(slot, &.{});
            return;
        }
        // 2. Space available in buffer
        if (ch.buffer.items.len < ch.capacity) {
            const copy = self.gpa.dupe(u8, data) catch {
                self.failOp(slot, .resource_exhausted);
                return;
            };
            ch.buffer.append(self.gpa, copy) catch {
                self.gpa.free(copy);
                self.failOp(slot, .resource_exhausted);
                return;
            };
            self.completeOp(slot, &.{});
            return;
        }
        // 3. Channel full / unbuffered with no receiver -> enqueue pending sender
        const copy: []u8 = if (data.len > 0)
            self.gpa.dupe(u8, data) catch {
                self.failOp(slot, .resource_exhausted);
                return;
            }
        else
            &.{};
        ch.send_waiters.append(self.gpa, .{ .op_id = slot.id, .data = copy }) catch {
            if (copy.len > 0) self.gpa.free(copy);
            self.failOp(slot, .resource_exhausted);
        };
    }

    fn doChanRecv(self: *Scheduler, ch: *Channel, slot: *OpSlot) void {
        var enc_buf: [uti.max_chan_msg_len + 16]u8 = undefined;

        // 1. Buffered item available
        if (ch.buffer.items.len > 0) {
            const msg = ch.buffer.orderedRemove(0);
            defer self.gpa.free(msg);
            const enc = uti.encodeResult(.{ .chan_recv = .{ .closed = false, .data = msg } }, &enc_buf) catch {
                self.failOp(slot, .internal_error);
                return;
            };
            self.completeOp(slot, enc);

            // If a sender was blocked on the full buffer, promote one into the freed slot!
            if (!ch.closed) {
                if (self.popLiveSendWaiter(ch)) |sw| {
                    ch.buffer.append(self.gpa, sw.data) catch {
                        if (sw.data.len > 0) self.gpa.free(sw.data);
                        self.completeSendWaiter(sw, .resource_exhausted);
                        return;
                    };
                    self.completeSendWaiter(sw, null);
                }
            }
            return;
        }

        // 2. Direct handoff from waiting sender (unbuffered rendezvous!)
        if (self.popLiveSendWaiter(ch)) |sw| {
            defer if (sw.data.len > 0) self.gpa.free(sw.data);
            const enc = uti.encodeResult(.{ .chan_recv = .{ .closed = false, .data = sw.data } }, &enc_buf) catch {
                self.failOp(slot, .internal_error);
                return;
            };
            self.completeOp(slot, enc);
            self.completeSendWaiter(sw, null);
            return;
        }

        // 3. Closed and empty -> immediate EOF (`closed = true`)
        if (ch.closed) {
            const enc = uti.encodeResult(.{ .chan_recv = .{ .closed = true, .data = &.{} } }, &enc_buf) catch unreachable;
            self.completeOp(slot, enc);
            return;
        }

        // 4. Empty and open -> enqueue pending receiver
        ch.recv_waiters.append(self.gpa, .{ .op_id = slot.id }) catch {
            self.failOp(slot, .resource_exhausted);
        };
    }

    fn doChanClose(self: *Scheduler, ch: *Channel, slot: *OpSlot) void {
        if (ch.closed) {
            self.failOp(slot, .channel_closed);
            return;
        }
        ch.closed = true;

        // Wake all blocked receivers with closed=true
        while (self.popLiveRecvWaiter(ch)) |rw| {
            self.completeRecvWaiter(rw, true, &.{});
        }
        // Fail all blocked senders with channel_closed
        while (self.popLiveSendWaiter(ch)) |sw| {
            if (sw.data.len > 0) self.gpa.free(sw.data);
            self.completeSendWaiter(sw, .channel_closed);
        }
        self.completeOp(slot, &.{});
    }

    fn doChanSelect(self: *Scheduler, req: *const uti.DecodedSelectRequest, slot: *OpSlot) void {
        const arms = req.arms();
        var chans: [uti.max_select_arms]*Channel = undefined;
        for (arms, 0..) |arm, i| {
            chans[i] = self.lookupChan(arm.handle) orelse {
                self.failOp(slot, .invalid_handle);
                return;
            };
        }

        // 1. Scan arms starting from rotating offset for fairness; fire first ready arm!
        const start = self.select_rr % arms.len;
        self.select_rr +%= 1;

        var enc_buf: [uti.max_chan_msg_len + 16]u8 = undefined;
        var offset: usize = 0;
        while (offset < arms.len) : (offset += 1) {
            const i = (start + offset) % arms.len;
            const arm = arms[i];
            const ch = chans[i];

            if (arm.kind == .recv) {
                if (ch.buffer.items.len > 0) {
                    const msg = ch.buffer.orderedRemove(0);
                    defer self.gpa.free(msg);
                    const enc = uti.encodeResult(.{ .chan_select = .{
                        .selected_arm = @intCast(i),
                        .closed = false,
                        .data = msg,
                    } }, &enc_buf) catch {
                        self.failOp(slot, .internal_error);
                        return;
                    };
                    self.completeOp(slot, enc);
                    if (!ch.closed) {
                        if (self.popLiveSendWaiter(ch)) |sw| {
                            ch.buffer.append(self.gpa, sw.data) catch {
                                if (sw.data.len > 0) self.gpa.free(sw.data);
                                self.completeSendWaiter(sw, .resource_exhausted);
                                return;
                            };
                            self.completeSendWaiter(sw, null);
                        }
                    }
                    return;
                }
                if (self.popLiveSendWaiter(ch)) |sw| {
                    defer if (sw.data.len > 0) self.gpa.free(sw.data);
                    const enc = uti.encodeResult(.{ .chan_select = .{
                        .selected_arm = @intCast(i),
                        .closed = false,
                        .data = sw.data,
                    } }, &enc_buf) catch {
                        self.failOp(slot, .internal_error);
                        return;
                    };
                    self.completeOp(slot, enc);
                    self.completeSendWaiter(sw, null);
                    return;
                }
                if (ch.closed) {
                    const enc = uti.encodeResult(.{ .chan_select = .{
                        .selected_arm = @intCast(i),
                        .closed = true,
                        .data = &.{},
                    } }, &enc_buf) catch unreachable;
                    self.completeOp(slot, enc);
                    return;
                }
            } else {
                // send arm
                if (ch.closed) {
                    self.failOp(slot, .channel_closed);
                    return;
                }
                if (self.popLiveRecvWaiter(ch)) |rw| {
                    self.completeRecvWaiter(rw, false, arm.data);
                    const enc = uti.encodeResult(.{ .chan_select = .{
                        .selected_arm = @intCast(i),
                        .closed = false,
                        .data = &.{},
                    } }, &enc_buf) catch unreachable;
                    self.completeOp(slot, enc);
                    return;
                }
                if (ch.buffer.items.len < ch.capacity) {
                    const copy = self.gpa.dupe(u8, arm.data) catch {
                        self.failOp(slot, .resource_exhausted);
                        return;
                    };
                    ch.buffer.append(self.gpa, copy) catch {
                        self.gpa.free(copy);
                        self.failOp(slot, .resource_exhausted);
                        return;
                    };
                    const enc = uti.encodeResult(.{ .chan_select = .{
                        .selected_arm = @intCast(i),
                        .closed = false,
                        .data = &.{},
                    } }, &enc_buf) catch unreachable;
                    self.completeOp(slot, enc);
                    return;
                }
            }
        }

        // 2. No arm ready: if `default` (non_blocking), return default arm immediately!
        if (req.non_blocking) {
            const enc = uti.encodeResult(.{ .chan_select = .{
                .selected_arm = uti.select_default_arm,
                .closed = false,
                .data = &.{},
            } }, &enc_buf) catch unreachable;
            self.completeOp(slot, enc);
            return;
        }

        // 3. Blocking select: register a shared SelectGroup across all arms
        const sg = self.gpa.create(SelectGroup) catch {
            self.failOp(slot, .resource_exhausted);
            return;
        };
        sg.* = .{
            .op_id = slot.id,
            .arm_count = @intCast(arms.len),
        };
        self.select_groups.append(self.gpa, sg) catch {
            self.gpa.destroy(sg);
            self.failOp(slot, .resource_exhausted);
            return;
        };

        for (arms, 0..) |arm, i| {
            const ch = chans[i];
            sg.arms[i] = .{ .chan_idx = self.chanIndex(ch), .kind = arm.kind };
            if (arm.kind == .recv) {
                ch.recv_waiters.append(self.gpa, .{
                    .op_id = slot.id,
                    .select_group = sg,
                    .arm_index = @intCast(i),
                }) catch {
                    self.cleanupSelectGroup(sg);
                    self.failOp(slot, .resource_exhausted);
                    return;
                };
            } else {
                const copy: []u8 = if (arm.data.len > 0)
                    self.gpa.dupe(u8, arm.data) catch {
                        self.cleanupSelectGroup(sg);
                        self.failOp(slot, .resource_exhausted);
                        return;
                    }
                else
                    &.{};
                ch.send_waiters.append(self.gpa, .{
                    .op_id = slot.id,
                    .data = copy,
                    .select_group = sg,
                    .arm_index = @intCast(i),
                }) catch {
                    if (copy.len > 0) self.gpa.free(copy);
                    self.cleanupSelectGroup(sg);
                    self.failOp(slot, .resource_exhausted);
                    return;
                };
            }
        }
    }
};
