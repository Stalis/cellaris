const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Core library module
    const dsos_mod = b.addModule("service_kernel_project", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Expose alias "dsos" internally
    const dsos_internal_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // RAMFS daemon binary
    const server_exe = b.addExecutable(.{
        .name = "ramfs-server",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/demos/ramfs_server.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "service_kernel_project", .module = dsos_mod },
            },
        }),
    });
    b.installArtifact(server_exe);

    // Client demo binary
    const demo_exe = b.addExecutable(.{
        .name = "ufsi-demo",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/demos/ufsi_demo.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "service_kernel_project", .module = dsos_mod },
            },
        }),
    });
    b.installArtifact(demo_exe);

    // Test runner options: supply path to built server executable
    const test_options = b.addOptions();
    test_options.addOptionPath("server_exe_path", server_exe.getEmittedBin());

    // Test step
    const test_step = b.step("test", "Run all unit, protocol, runtime, and integration tests");

    const test_roots = [_][]const u8{
        "src/root.zig",
        "tests/protocol/wire_test.zig",
        "tests/protocol/ufsi_test.zig",
        "tests/protocol/ufsi_fs_test.zig",
        "tests/runtime/runtime_test.zig",
        "tests/integration/integration_test.zig",
    };

    for (test_roots) |root_path| {
        const t = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path(root_path),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "dsos", .module = dsos_internal_mod },
                    .{ .name = "service_kernel_project", .module = dsos_mod },
                    .{ .name = "build_options", .module = test_options.createModule() },
                },
            }),
        });
        const run_t = b.addRunArtifact(t);
        test_step.dependOn(&run_t.step);
    }
}
