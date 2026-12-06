//! Freestanding-safe operation outcome and error types shared across the
//! client runtime, Wasm Host ABI, scheduler, and in-kernel services.
const std = @import("std");
const wire = @import("wire.zig");

pub const State = enum {
    free,
    /// Slot reserved, frame being written to the transport.
    pending_submission,
    /// Frame handed to the transport; no ACCEPTED yet.
    submitted,
    /// Provider queued the operation for execution.
    accepted,
    completed,
    failed,
    /// Caller abandoned the operation locally. NOT a rollback: the provider
    /// may still execute it; the result is discarded on arrival.
    cancelled,
    /// Transport broke after the request may have reached the provider.
    /// The operation may or may not have been executed.
    outcome_unknown,

    pub fn isTerminal(s: State) bool {
        return switch (s) {
            .completed, .failed, .outcome_unknown => true,
            else => false,
        };
    }
};

pub const Completion = struct {
    /// Owned; free with `deinit` using the endpoint's allocator.
    payload: []u8,

    pub fn deinit(c: Completion, gpa: std.mem.Allocator) void {
        gpa.free(c.payload);
    }
};

pub const Outcome = union(enum) {
    completed: Completion,
    /// `accepted == false` means the provider rejected the request before
    /// execution (safe to resubmit); `true` means it executed and failed.
    failed: struct { code: wire.ErrorCode, accepted: bool },
    outcome_unknown,
};

pub const SubmitError = error{ Disconnected, TooManyOutstanding, PayloadTooLarge };
pub const WaitError = error{ Timeout, Canceled, UnknownOperation };
