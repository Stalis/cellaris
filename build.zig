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

    // UCI KV configuration daemon binary
    const config_server_exe = b.addExecutable(.{
        .name = "config-server",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/demos/config_server.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "service_kernel_project", .module = dsos_mod },
            },
        }),
    });
    b.installArtifact(config_server_exe);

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

    // Sandboxed Wasm executor binary
    const exec_exe = b.addExecutable(.{
        .name = "dsos-exec",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/demos/dsos_exec.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "service_kernel_project", .module = dsos_mod },
            },
        }),
    });
    b.installArtifact(exec_exe);

    // Kernel + interactive Wasm shell boot binary
    const boot_exe = b.addExecutable(.{
        .name = "dsos-boot",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/demos/dsos_boot.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "service_kernel_project", .module = dsos_mod },
            },
        }),
    });
    b.installArtifact(boot_exe);

    // WebAssembly guest target (freestanding: NO WASI, NO POSIX, DSOS ABI only)
    const wasm_target = b.resolveTargetQuery(.{
        .cpu_arch = .wasm32,
        .os_tag = .freestanding,
    });
    const wasm_protocols_mod = b.createModule(.{
        .root_source_file = b.path("src/protocols/root.zig"),
        .target = wasm_target,
        .optimize = .ReleaseSmall,
    });
    const guest_sdk_mod = b.createModule(.{
        .root_source_file = b.path("src/guest/dsos.zig"),
        .target = wasm_target,
        .optimize = .ReleaseSmall,
        .imports = &.{
            .{ .name = "protocols", .module = wasm_protocols_mod },
        },
    });

    const ufsi_guest_wasm = b.addExecutable(.{
        .name = "ufsi-app",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/guest/apps/ufsi_app.zig"),
            .target = wasm_target,
            .optimize = .ReleaseSmall,
            .imports = &.{
                .{ .name = "dsos_guest", .module = guest_sdk_mod },
            },
        }),
    });
    ufsi_guest_wasm.entry = .disabled;
    ufsi_guest_wasm.rdynamic = true;
    b.installArtifact(ufsi_guest_wasm);

    const uci_guest_wasm = b.addExecutable(.{
        .name = "uci-app",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/guest/apps/uci_app.zig"),
            .target = wasm_target,
            .optimize = .ReleaseSmall,
            .imports = &.{
                .{ .name = "dsos_guest", .module = guest_sdk_mod },
            },
        }),
    });
    uci_guest_wasm.entry = .disabled;
    uci_guest_wasm.rdynamic = true;
    b.installArtifact(uci_guest_wasm);

    const uti_guest_wasm = b.addExecutable(.{
        .name = "uti-app",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/guest/apps/uti_app.zig"),
            .target = wasm_target,
            .optimize = .ReleaseSmall,
            .imports = &.{
                .{ .name = "dsos_guest", .module = guest_sdk_mod },
            },
        }),
    });
    uti_guest_wasm.entry = .disabled;
    uti_guest_wasm.rdynamic = true;
    b.installArtifact(uti_guest_wasm);

    const http_server_wasm = b.addExecutable(.{
        .name = "http-server",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/guest/apps/http_server.zig"),
            .target = wasm_target,
            .optimize = .ReleaseSmall,
            .imports = &.{
                .{ .name = "dsos_guest", .module = guest_sdk_mod },
            },
        }),
    });
    http_server_wasm.entry = .disabled;
    http_server_wasm.rdynamic = true;
    b.installArtifact(http_server_wasm);

    const upi_guest_wasm = b.addExecutable(.{
        .name = "upi-app",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/guest/apps/upi_app.zig"),
            .target = wasm_target,
            .optimize = .ReleaseSmall,
            .imports = &.{
                .{ .name = "dsos_guest", .module = guest_sdk_mod },
            },
        }),
    });
    upi_guest_wasm.entry = .disabled;
    upi_guest_wasm.rdynamic = true;
    b.installArtifact(upi_guest_wasm);

    const dsh_guest_wasm = b.addExecutable(.{
        .name = "dsh",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/guest/apps/dsh.zig"),
            .target = wasm_target,
            .optimize = .ReleaseSmall,
            .imports = &.{
                .{ .name = "dsos_guest", .module = guest_sdk_mod },
            },
        }),
    });
    dsh_guest_wasm.entry = .disabled;
    dsh_guest_wasm.rdynamic = true;
    b.installArtifact(dsh_guest_wasm);

    const deadlock_guest_wasm = b.addExecutable(.{
        .name = "deadlock-app",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/guest/apps/deadlock_app.zig"),
            .target = wasm_target,
            .optimize = .ReleaseSmall,
            .imports = &.{
                .{ .name = "dsos_guest", .module = guest_sdk_mod },
            },
        }),
    });
    deadlock_guest_wasm.entry = .disabled;
    deadlock_guest_wasm.rdynamic = true;

    const rogue_guest_wasm = b.addExecutable(.{
        .name = "rogue-app",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/guest/apps/rogue_app.zig"),
            .target = wasm_target,
            .optimize = .ReleaseSmall,
        }),
    });
    rogue_guest_wasm.entry = .disabled;
    rogue_guest_wasm.rdynamic = true;

    // Test runner options: supply paths to built binaries and guest wasm modules
    const test_options = b.addOptions();
    test_options.addOptionPath("server_exe_path", server_exe.getEmittedBin());
    test_options.addOptionPath("config_server_exe_path", config_server_exe.getEmittedBin());
    test_options.addOptionPath("ufsi_app_wasm_path", ufsi_guest_wasm.getEmittedBin());
    test_options.addOptionPath("uci_app_wasm_path", uci_guest_wasm.getEmittedBin());
    test_options.addOptionPath("uti_app_wasm_path", uti_guest_wasm.getEmittedBin());
    test_options.addOptionPath("http_server_wasm_path", http_server_wasm.getEmittedBin());
    test_options.addOptionPath("upi_app_wasm_path", upi_guest_wasm.getEmittedBin());
    test_options.addOptionPath("dsh_wasm_path", dsh_guest_wasm.getEmittedBin());
    test_options.addOptionPath("deadlock_app_wasm_path", deadlock_guest_wasm.getEmittedBin());
    test_options.addOptionPath("rogue_app_wasm_path", rogue_guest_wasm.getEmittedBin());

    const test_options_mod = test_options.createModule();

    // Dedicated sandbox-friendly test step (Wasm + Auth + UCI + UTI + Kernel/UPI, no sockets required)
    const wasm_test_step = b.step("test-wasm", "Run WebAssembly, Auth, UCI, UTI, and Kernel UPI tests (no sockets)");
    for ([_][]const u8{
        "tests/protocol/auth_uci_test.zig",
        "tests/exec/wasm_test.zig",
        "tests/exec/uti_test.zig",
        "tests/kernel/kernel_test.zig",
    }) |root_path| {
        const t = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path(root_path),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "dsos", .module = dsos_internal_mod },
                    .{ .name = "service_kernel_project", .module = dsos_mod },
                    .{ .name = "build_options", .module = test_options_mod },
                },
            }),
        });
        const run_t = b.addRunArtifact(t);
        wasm_test_step.dependOn(&run_t.step);
    }

    // Full test step
    const test_step = b.step("test", "Run all unit, protocol, auth, UCI, UTI, runtime, wasm, and integration tests");

    const test_roots = [_][]const u8{
        "src/root.zig",
        "tests/protocol/wire_test.zig",
        "tests/protocol/ufsi_test.zig",
        "tests/protocol/auth_uci_test.zig",
        "tests/protocol/ufsi_fs_test.zig",
        "tests/runtime/runtime_test.zig",
        "tests/exec/wasm_test.zig",
        "tests/exec/uti_test.zig",
        "tests/kernel/kernel_test.zig",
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
                    .{ .name = "build_options", .module = test_options_mod },
                },
            }),
        });
        const run_t = b.addRunArtifact(t);
        test_step.dependOn(&run_t.step);
    }
}
