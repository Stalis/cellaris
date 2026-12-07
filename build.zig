const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Core library module (links static C99 native module `c_memfs.c` and host libc for DynLib)
    const cellaris_mod = b.addModule("cellaris", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    cellaris_mod.addIncludePath(b.path("include"));
    cellaris_mod.addCSourceFile(.{
        .file = b.path("src/modules/c_memfs/c_memfs.c"),
        .flags = &.{ "-std=c99", "-DCELLARIS_KMOD_STATIC_ONLY", "-fno-stack-protector", "-Wall", "-Wextra" },
    });

    // Dynamic native C99 `.cmod` for host (`dlopen` / `std.DynLib`)
    const c_memfs_host_mod = b.createModule(.{
        .target = target,
        .optimize = .ReleaseFast,
        .pic = true,
        .link_libc = false,
    });
    c_memfs_host_mod.addIncludePath(b.path("include"));
    c_memfs_host_mod.addCSourceFile(.{
        .file = b.path("src/modules/c_memfs/c_memfs.c"),
        .flags = &.{ "-std=c99", "-fPIC", "-fno-stack-protector", "-Wall", "-Wextra" },
    });
    const c_memfs_host_lib = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "c-memfs",
        .root_module = c_memfs_host_mod,
    });
    b.getInstallStep().dependOn(&b.addInstallBinFile(c_memfs_host_lib.getEmittedBin(), "c-memfs.cmod").step);

    // RAMFS daemon binary
    const server_exe = b.addExecutable(.{
        .name = "ramfs-server",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/demos/ramfs_server.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "cellaris", .module = cellaris_mod },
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
                .{ .name = "cellaris", .module = cellaris_mod },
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
                .{ .name = "cellaris", .module = cellaris_mod },
            },
        }),
    });
    b.installArtifact(demo_exe);

    // Sandboxed Wasm executor binary
    const exec_exe = b.addExecutable(.{
        .name = "cellaris-exec",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/demos/cellaris_exec.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "cellaris", .module = cellaris_mod },
            },
        }),
    });
    b.installArtifact(exec_exe);

    // Kernel + interactive Wasm shell boot binary
    const boot_exe = b.addExecutable(.{
        .name = "cellaris-boot",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/demos/cellaris_boot.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "cellaris", .module = cellaris_mod },
            },
        }),
    });
    b.installArtifact(boot_exe);

    // WebAssembly guest target (freestanding: NO WASI, NO POSIX, Cellaris ABI only)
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
        .root_source_file = b.path("src/guest/cellaris.zig"),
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
                .{ .name = "cellaris_guest", .module = guest_sdk_mod },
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
                .{ .name = "cellaris_guest", .module = guest_sdk_mod },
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
                .{ .name = "cellaris_guest", .module = guest_sdk_mod },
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
                .{ .name = "cellaris_guest", .module = guest_sdk_mod },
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
                .{ .name = "cellaris_guest", .module = guest_sdk_mod },
            },
        }),
    });
    upi_guest_wasm.entry = .disabled;
    upi_guest_wasm.rdynamic = true;
    b.installArtifact(upi_guest_wasm);

    const cellsh_guest_wasm = b.addExecutable(.{
        .name = "cellsh",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/guest/apps/cellsh.zig"),
            .target = wasm_target,
            .optimize = .ReleaseSmall,
            .imports = &.{
                .{ .name = "cellaris_guest", .module = guest_sdk_mod },
            },
        }),
    });
    cellsh_guest_wasm.entry = .disabled;
    cellsh_guest_wasm.rdynamic = true;
    b.installArtifact(cellsh_guest_wasm);

    const deadlock_guest_wasm = b.addExecutable(.{
        .name = "deadlock-app",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/guest/apps/deadlock_app.zig"),
            .target = wasm_target,
            .optimize = .ReleaseSmall,
            .imports = &.{
                .{ .name = "cellaris_guest", .module = guest_sdk_mod },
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

    // Build-time manifest embedder tool (inserts validated TOML into Wasm custom section "cellaris.manifest")
    const embed_manifest_exe = b.addExecutable(.{
        .name = "embed-manifest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tools/embed_manifest.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseFast,
            .imports = &.{
                .{ .name = "manifest", .module = b.createModule(.{
                    .root_source_file = b.path("src/protocols/core/manifest.zig"),
                    .target = b.graph.host,
                }) },
            },
        }),
    });

    // Manifest-driven Wasm service: file-server.wasm (provides ufsi/v1 "output", depends on "default" + "logs" + optional "web-api")
    const file_server_raw = b.addExecutable(.{
        .name = "file-server-raw",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/guest/apps/file_server.zig"),
            .target = wasm_target,
            .optimize = .ReleaseSmall,
            .imports = &.{
                .{ .name = "cellaris_guest", .module = guest_sdk_mod },
            },
        }),
    });
    file_server_raw.entry = .disabled;
    file_server_raw.rdynamic = true;

    const embed_file_server = b.addRunArtifact(embed_manifest_exe);
    embed_file_server.addArtifactArg(file_server_raw);
    embed_file_server.addFileArg(b.path("src/guest/apps/file_server.toml"));
    const file_server_wasm = embed_file_server.addOutputFileArg("file-server.wasm");
    b.getInstallStep().dependOn(&b.addInstallBinFile(file_server_wasm, "file-server.wasm").step);

    // Manifest-driven Wasm consumer: fs-reader.wasm (depends on "default" ufsi/v1 read+traverse)
    const fs_reader_raw = b.addExecutable(.{
        .name = "fs-reader-raw",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/guest/apps/fs_reader.zig"),
            .target = wasm_target,
            .optimize = .ReleaseSmall,
            .imports = &.{
                .{ .name = "cellaris_guest", .module = guest_sdk_mod },
            },
        }),
    });
    fs_reader_raw.entry = .disabled;
    fs_reader_raw.rdynamic = true;

    const embed_fs_reader = b.addRunArtifact(embed_manifest_exe);
    embed_fs_reader.addArtifactArg(fs_reader_raw);
    embed_fs_reader.addFileArg(b.path("src/guest/apps/fs_reader.toml"));
    const fs_reader_wasm = embed_fs_reader.addOutputFileArg("fs-reader.wasm");
    b.getInstallStep().dependOn(&b.addInstallBinFile(fs_reader_wasm, "fs-reader.wasm").step);

    // -------------------------------------------------------------------------
    // Bare-Metal aarch64 Kernel (`zig-out/bin/cellaris-kernel.elf`, QEMU `virt`)
    // -------------------------------------------------------------------------
    const aarch64_target = b.resolveTargetQuery(.{
        .cpu_arch = .aarch64,
        .os_tag = .freestanding,
        .abi = .none,
    });
    const qemu_hvf = b.option(
        bool,
        "hvf",
        "Use macOS Apple Silicon Hypervisor.framework (-accel hvf -cpu host) for run-qemu",
    ) orelse false;

    const kernel_core_mod = b.createModule(.{
        .root_source_file = b.path("src/kernel_root.zig"),
        .target = aarch64_target,
        .optimize = .ReleaseSafe,
    });
    kernel_core_mod.addIncludePath(b.path("include"));
    kernel_core_mod.addCSourceFile(.{
        .file = b.path("src/modules/c_memfs/c_memfs.c"),
        .flags = &.{ "-std=c99", "-ffreestanding", "-DCELLARIS_KMOD_STATIC_ONLY", "-fno-stack-protector", "-Wall", "-Wextra" },
    });

    // Dynamic native C99 `.cmod` for bare-metal `aarch64` (PIC ELF64 `ET_DYN`, zero libc)
    // Uses `aarch64-linux-none` target solely to emit standard ELF64 `ET_DYN` PIC output
    // with `-ffreestanding` and zero libc/OS imports.
    const aarch64_cmod_target = b.resolveTargetQuery(.{
        .cpu_arch = .aarch64,
        .os_tag = .linux,
        .abi = .none,
    });
    const c_memfs_aarch64_mod = b.createModule(.{
        .target = aarch64_cmod_target,
        .optimize = .ReleaseFast,
        .pic = true,
        .link_libc = false,
    });
    c_memfs_aarch64_mod.addIncludePath(b.path("include"));
    c_memfs_aarch64_mod.addCSourceFile(.{
        .file = b.path("src/modules/c_memfs/c_memfs.c"),
        .flags = &.{ "-std=c99", "-ffreestanding", "-fPIC", "-fno-stack-protector", "-Wall", "-Wextra" },
    });
    const c_memfs_aarch64_lib = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "c-memfs-aarch64",
        .root_module = c_memfs_aarch64_mod,
    });
    b.getInstallStep().dependOn(&b.addInstallBinFile(c_memfs_aarch64_lib.getEmittedBin(), "c-memfs-aarch64.cmod").step);

    const kernel_root_mod = b.createModule(.{
        .root_source_file = b.path("src/arch/aarch64/main.zig"),
        .target = aarch64_target,
        .optimize = .ReleaseSafe,
        .imports = &.{
            .{ .name = "kernel_core", .module = kernel_core_mod },
        },
    });
    kernel_root_mod.addAssemblyFile(b.path("src/arch/aarch64/boot.S"));
    kernel_root_mod.addAnonymousImport("cellsh.wasm", .{ .root_source_file = cellsh_guest_wasm.getEmittedBin() });
    kernel_root_mod.addAnonymousImport("ufsi-app.wasm", .{ .root_source_file = ufsi_guest_wasm.getEmittedBin() });
    kernel_root_mod.addAnonymousImport("uci-app.wasm", .{ .root_source_file = uci_guest_wasm.getEmittedBin() });
    kernel_root_mod.addAnonymousImport("uti-app.wasm", .{ .root_source_file = uti_guest_wasm.getEmittedBin() });
    kernel_root_mod.addAnonymousImport("upi-app.wasm", .{ .root_source_file = upi_guest_wasm.getEmittedBin() });
    kernel_root_mod.addAnonymousImport("rogue-app.wasm", .{ .root_source_file = rogue_guest_wasm.getEmittedBin() });
    kernel_root_mod.addAnonymousImport("file-server.wasm", .{ .root_source_file = file_server_wasm });
    kernel_root_mod.addAnonymousImport("fs-reader.wasm", .{ .root_source_file = fs_reader_wasm });
    kernel_root_mod.addAnonymousImport("c-memfs.cmod", .{ .root_source_file = c_memfs_aarch64_lib.getEmittedBin() });

    const kernel_elf = b.addExecutable(.{
        .name = "cellaris-kernel.elf",
        .root_module = kernel_root_mod,
    });
    kernel_elf.setLinkerScript(b.path("src/arch/aarch64/linker.ld"));

    const install_kernel = b.addInstallArtifact(kernel_elf, .{});
    const kernel_step = b.step("kernel", "Build bare-metal aarch64 Cellaris kernel ELF (zig-out/bin/cellaris-kernel.elf)");
    kernel_step.dependOn(&install_kernel.step);

    const run_qemu = b.addSystemCommand(&.{
        "qemu-system-aarch64",
        "-M",
        "virt",
        "-nographic",
        "-m",
        "64M",
    });
    if (qemu_hvf) {
        run_qemu.addArgs(&.{ "-accel", "hvf", "-cpu", "host" });
    } else {
        run_qemu.addArgs(&.{ "-cpu", "cortex-a57" });
    }
    run_qemu.addArg("-kernel");
    run_qemu.addArtifactArg(kernel_elf);
    const run_qemu_step = b.step("run-qemu", "Boot bare-metal aarch64 Cellaris kernel interactively in QEMU");
    run_qemu_step.dependOn(&run_qemu.step);

    const test_qemu = b.addSystemCommand(&.{ "python3", "tests/qemu_smoke.py" });
    test_qemu.addArtifactArg(kernel_elf);
    if (qemu_hvf) test_qemu.addArg("--hvf");
    const test_qemu_step = b.step("test-qemu", "Run automated bare-metal aarch64 QEMU smoke test");
    test_qemu_step.dependOn(&test_qemu.step);

    // Test runner options: supply paths to built binaries and guest wasm modules
    const test_options = b.addOptions();
    test_options.addOptionPath("server_exe_path", server_exe.getEmittedBin());
    test_options.addOptionPath("config_server_exe_path", config_server_exe.getEmittedBin());
    test_options.addOptionPath("ufsi_app_wasm_path", ufsi_guest_wasm.getEmittedBin());
    test_options.addOptionPath("uci_app_wasm_path", uci_guest_wasm.getEmittedBin());
    test_options.addOptionPath("uti_app_wasm_path", uti_guest_wasm.getEmittedBin());
    test_options.addOptionPath("http_server_wasm_path", http_server_wasm.getEmittedBin());
    test_options.addOptionPath("upi_app_wasm_path", upi_guest_wasm.getEmittedBin());
    test_options.addOptionPath("cellsh_wasm_path", cellsh_guest_wasm.getEmittedBin());
    test_options.addOptionPath("deadlock_app_wasm_path", deadlock_guest_wasm.getEmittedBin());
    test_options.addOptionPath("rogue_app_wasm_path", rogue_guest_wasm.getEmittedBin());
    test_options.addOptionPath("file_server_wasm_path", file_server_wasm);
    test_options.addOptionPath("fs_reader_wasm_path", fs_reader_wasm);
    test_options.addOptionPath("c_memfs_host_cmod_path", c_memfs_host_lib.getEmittedBin());
    test_options.addOptionPath("c_memfs_aarch64_cmod_path", c_memfs_aarch64_lib.getEmittedBin());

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
                    .{ .name = "cellaris", .module = cellaris_mod },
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
                    .{ .name = "cellaris", .module = cellaris_mod },
                    .{ .name = "build_options", .module = test_options_mod },
                },
            }),
        });
        const run_t = b.addRunArtifact(t);
        test_step.dependOn(&run_t.step);
    }
}
