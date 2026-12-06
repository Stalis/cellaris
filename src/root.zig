//! Unified root module for the DSOS protocol prototype library.
pub const wire = @import("protocols/core/wire.zig");
pub const auth = @import("protocols/core/auth.zig");
pub const ufsi = @import("protocols/ufsi/v1.zig");
pub const uti = @import("protocols/uti/v1.zig");
pub const uni = @import("protocols/uni/v1.zig");
pub const uci = @import("protocols/uci/v1.zig");
pub const upi = @import("protocols/upi/v1.zig");
pub const uconi = @import("protocols/uconi/v1.zig");
pub const transport = @import("transports/transport.zig");
pub const local_transport = @import("transports/local/local.zig");
pub const tcp_transport = @import("transports/tcp/tcp.zig");
pub const client_rt = @import("runtime/client.zig");
pub const server_rt = @import("runtime/server.zig");
pub const ramfs = @import("services/ramfs/ramfs.zig");
pub const kvconfig = @import("services/kvconfig/kvconfig.zig");
pub const netd = @import("services/netd/netd.zig");
pub const uconi_srv = @import("services/uconi/uconi.zig");
pub const ufsi_client = @import("clients/ufsi/client.zig");
pub const uci_client = @import("clients/uci/client.zig");
pub const exec_host = @import("exec/host.zig");
pub const scheduler = @import("exec/scheduler.zig");
pub const wasm = @import("exec/wasm/wasm.zig");
pub const kernel = @import("kernel/kernel.zig");

test {
    _ = wire;
    _ = auth;
    _ = ufsi;
    _ = uti;
    _ = uni;
    _ = uci;
    _ = upi;
    _ = uconi;
    _ = transport;
    _ = client_rt;
    _ = server_rt;
    _ = ramfs;
    _ = kvconfig;
    _ = netd;
    _ = uconi_srv;
    _ = ufsi_client;
    _ = uci_client;
    _ = exec_host;
    _ = scheduler;
    _ = wasm;
    _ = kernel;
}
