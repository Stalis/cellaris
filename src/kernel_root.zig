//! Freestanding-safe Cellaris Kernel root module (no sockets, no POSIX, no std.Io).
//! Imported by bare-metal architecture entry points (`src/arch/aarch64/main.zig`).
pub const pal = @import("pal/pal.zig");
pub const wire = @import("protocols/core/wire.zig");
pub const outcome = @import("protocols/core/outcome.zig");
pub const auth = @import("protocols/core/auth.zig");
pub const manifest = @import("protocols/core/manifest.zig");
pub const ufsi = @import("protocols/ufsi/v1.zig");
pub const uti = @import("protocols/uti/v1.zig");
pub const uni = @import("protocols/uni/v1.zig");
pub const uci = @import("protocols/uci/v1.zig");
pub const upi = @import("protocols/upi/v1.zig");
pub const uconi = @import("protocols/uconi/v1.zig");
pub const usvc = @import("protocols/usvc/v1.zig");
pub const ramfs = @import("services/ramfs/ramfs.zig");
pub const kvconfig = @import("services/kvconfig/kvconfig.zig");
pub const uconi_srv = @import("services/uconi/uconi.zig");
pub const exec_host = @import("exec/host.zig");
pub const scheduler = @import("exec/scheduler.zig");
pub const wasm = @import("exec/wasm/wasm.zig");
pub const quota = @import("kernel/quota.zig");
pub const initrd = @import("kernel/initrd.zig");
pub const kmod_abi = @import("kernel/kmod_abi.zig");
pub const dyn_loader = @import("kernel/dyn_loader.zig");
pub const kernel = @import("kernel/kernel.zig");
