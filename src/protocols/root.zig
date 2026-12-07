//! Layer A — Protocol definitions root (freestanding-compatible for both host and Wasm guests).
pub const wire = @import("core/wire.zig");
pub const auth = @import("core/auth.zig");
pub const manifest = @import("core/manifest.zig");
pub const ufsi = @import("ufsi/v1.zig");
pub const uti = @import("uti/v1.zig");
pub const uni = @import("uni/v1.zig");
pub const uci = @import("uci/v1.zig");
pub const upi = @import("upi/v1.zig");
pub const uconi = @import("uconi/v1.zig");
pub const usvc = @import("usvc/v1.zig");
