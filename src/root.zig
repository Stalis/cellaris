//! Unified root module for the DSOS protocol prototype library.
pub const wire = @import("protocols/core/wire.zig");
pub const ufsi = @import("protocols/ufsi/v1.zig");
pub const transport = @import("transports/transport.zig");
pub const local_transport = @import("transports/local/local.zig");
pub const tcp_transport = @import("transports/tcp/tcp.zig");
pub const client_rt = @import("runtime/client.zig");
pub const server_rt = @import("runtime/server.zig");
pub const ramfs = @import("services/ramfs/ramfs.zig");
pub const ufsi_client = @import("clients/ufsi/client.zig");
pub const exec_host = @import("exec/host.zig");
pub const wasm = @import("exec/wasm/wasm.zig");

test {
    _ = wire;
    _ = ufsi;
    _ = transport;
    _ = client_rt;
    _ = server_rt;
    _ = ramfs;
    _ = ufsi_client;
    _ = exec_host;
    _ = wasm;
}
