//! Layer E — Cellaris WebAssembly execution runtime facade.
pub const module = @import("module.zig");
pub const vm = @import("vm.zig");

const std = @import("std");
const host = @import("../host.zig");
const scheduler = @import("../scheduler.zig");

pub const ExecResult = struct {
    exit_code: i32,
    instructions_executed: u64,
    fuel_remaining: u64,
};

pub const ExecError = module.ParseError || vm.TrapError;
pub const ScheduledExecError = module.ParseError || scheduler.ScheduleError;

/// Parses, strictly verifies against `verify_policy`, instantiates, and runs `_start`
/// in standalone single-fiber mode.
pub fn execute(
    gpa: std.mem.Allocator,
    wasm_bytes: []const u8,
    host_env: *host.Host,
    verify_policy: module.VerifyPolicy,
    run_options: vm.RunOptions,
) ExecError!ExecResult {
    var mod = try module.parseAndVerify(gpa, wasm_bytes, verify_policy);
    defer mod.deinit();

    var inst = try vm.Instance.init(gpa, &mod, host_env, run_options);
    defer inst.deinit();

    const code = try inst.runStart();
    return .{
        .exit_code = code,
        .instructions_executed = inst.instructions_executed,
        .fuel_remaining = inst.fuel_remaining orelse 0,
    };
}

/// Parses, verifies, grants a UTI v1 capability backed by the Go-style
/// deterministic scheduler, and runs `_start` with full goroutine & CSP channel support.
pub fn executeScheduled(
    gpa: std.mem.Allocator,
    wasm_bytes: []const u8,
    host_env: *host.Host,
    verify_policy: module.VerifyPolicy,
    run_options: vm.RunOptions,
    sched_options: scheduler.SchedulerOptions,
) ScheduledExecError!scheduler.RunStats {
    var mod = try module.parseAndVerify(gpa, wasm_bytes, verify_policy);
    defer mod.deinit();

    var inst = try vm.Instance.init(gpa, &mod, host_env, run_options);
    defer inst.deinit();

    var sched = try scheduler.Scheduler.init(gpa, &inst, host_env, sched_options);
    defer sched.deinit();

    return sched.runStart();
}
