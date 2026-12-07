//! Cellaris Boot Launcher (`cellaris-boot`) — Boots the Cellaris Kernel and launches `cellsh.wasm`.
//!
//! 1. Initializes the Cellaris Kernel Service Manager with built-in UFSI, UCI, UNI, UPI, UConI.
//! 2. Loads compiled `.wasm` services into kernel UFSI (`/cellsh.wasm`, `/http-server.wasm`, etc.).
//! 3. Spawns `/cellsh.wasm` connected to interactive stdio via `UConI v1`.
//! 4. On shell exit, cleanly stops all running background daemons and tears down the kernel.
const std = @import("std");
const Io = std.Io;
const cellaris = @import("cellaris");
const auth = cellaris.auth;
const uconi_srv = cellaris.uconi_srv;
const kernel_mod = cellaris.kernel;

fn tryInstallFromDisk(kern: *kernel_mod.Kernel, gpa: std.mem.Allocator, io: Io, disk_path: []const u8, ufsi_path: []const u8) bool {
    const bytes = Io.Dir.cwd().readFileAlloc(io, disk_path, gpa, .limited(8 * 1024 * 1024)) catch return false;
    defer gpa.free(bytes);
    kern.installModule(ufsi_path, bytes) catch return false;
    return true;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    const con = try uconi_srv.ConsoleService.init(gpa, io, .stdio);
    defer con.deinit();

    const kern = try kernel_mod.Kernel.init(gpa, io, .{
        .console = con,
        .virtual_clock = false,
    });
    defer kern.deinit();

    // Load compiled Wasm modules into kernel UFSI
    const bin_modules = [_]struct { disk: []const u8, ufsi: []const u8 }{
        .{ .disk = "zig-out/bin/cellsh.wasm", .ufsi = "/cellsh.wasm" },
        .{ .disk = "zig-out/bin/ufsi-app.wasm", .ufsi = "/ufsi-app.wasm" },
        .{ .disk = "zig-out/bin/uci-app.wasm", .ufsi = "/uci-app.wasm" },
        .{ .disk = "zig-out/bin/uti-app.wasm", .ufsi = "/uti-app.wasm" },
        .{ .disk = "zig-out/bin/upi-app.wasm", .ufsi = "/upi-app.wasm" },
        .{ .disk = "zig-out/bin/http-server.wasm", .ufsi = "/http-server.wasm" },
        .{ .disk = "zig-out/bin/file-server.wasm", .ufsi = "/file-server.wasm" },
        .{ .disk = "zig-out/bin/fs-reader.wasm", .ufsi = "/fs-reader.wasm" },
        .{ .disk = "zig-out/bin/c-memfs.cmod", .ufsi = "/c-memfs.cmod" },
        .{ .disk = "guests/ts/build/ts-http-server.wasm", .ufsi = "/ts-http-server.wasm" },
    };

    var loaded_cellsh = false;
    for (bin_modules) |m| {
        if (tryInstallFromDisk(kern, gpa, io, m.disk, m.ufsi)) {
            if (std.mem.eql(u8, m.ufsi, "/cellsh.wasm")) loaded_cellsh = true;
        }
    }

    if (!loaded_cellsh) {
        std.debug.print("cellaris-boot: zig-out/bin/cellsh.wasm not found. Run `zig build` first.\n", .{});
        return error.MissingShellModule;
    }

    // Pre-seed useful config defaults in UCI
    try kern.seedConfig("webapp.host", "127.0.0.1");
    try kern.seedConfig("webapp.port", "8080");
    try kern.seedConfig("webapp.title", "Cellaris Shell Web");
    try kern.seedConfig("tsweb.host", "127.0.0.1");
    try kern.seedConfig("tsweb.port", "8081");
    try kern.seedConfig("tsweb.title", "Cellaris TypeScript Shell Web");
    try kern.seedConfig("app_beta.secret", "kernel-protected-secret");

    // Pre-defined declarative service units (start via `svc start webapp` or `svc enable webapp`)
    try kern.seedConfig("svc.webapp.module", "/http-server.wasm");
    try kern.seedConfig("svc.webapp.kind", "daemon");
    try kern.seedConfig("svc.webapp.restart", "on-failure");
    try kern.seedConfig("svc.webapp.grants", "ufsi,uci:webapp.:ro,uni:tcp:127.0.0.1:8080");
    try kern.seedConfig("svc.webapp.enabled", "false");

    _ = try kern.startEnabledUnits();

    // Launch cellsh.wasm as a supervised (non-restarting, unlimited-fuel) interactive shell service
    const cellsh_sid = try kern.spawnService(.{
        .kind = .daemon,
        .restart_policy = .never,
        .fuel = 0,
        .name = "cellsh",
        .module_path = "/cellsh.wasm",
        .grants = &.{
            .{ .interface = .uconi, .rights = auth.Rights.read_write, .scope = "*" },
            .{ .interface = .upi, .rights = auth.Rights.all, .scope = "*" },
            .{ .interface = .ufsi, .rights = auth.Rights.read_write, .scope = "*" },
            .{ .interface = .uci, .rights = auth.Rights.all, .scope = "*" },
        },
    });

    _ = try kern.waitService(cellsh_sid);
    kern.shutdown();
}
