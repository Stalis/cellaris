#!/usr/bin/env python3
"""End-to-end bare-metal aarch64 QEMU boot & cellsh.wasm smoke test."""
import subprocess
import sys

SCRIPT = "\n".join([
    "help",
    "svc help",
    "caps",
    "svc list",
    "svc status cellsh",
    "svc units",
    "ls",
    "touch /bare.txt",
    "write /bare.txt Hello from aarch64 bare-metal Cellaris!",
    "cat /bare.txt",
    "cp /bare.txt /copy.txt",
    "mv /copy.txt /moved.txt",
    "cat /moved.txt",
    "rm /moved.txt",
    "stat /moved.txt",
    "cfg get system.arch",
    "cfg get system.mode",
    "svc run /ufsi-app.wasm --as fsjob --grant ufsi",
    "rm /wasm-hello.txt",
    "svc run /uci-app.wasm --as app_alpha --grant uci:app_alpha.:rw",
    "svc start demo-go",
    "svc restart demo-go",
    "svc status demo-go",
    "svc run /upi-app.wasm --as orch --grant upi",
    "svc inspect /cellsh.wasm",
    "svc inspect /file-server.wasm",
    "svc volume create barelogs",
    "svc register file-server.wasm --name bare-fs",
    "svc bind bare-fs logs ufsi://barelogs",
    "svc start bare-fs",
    "svc providers",
    "svc register fs-reader.wasm --name bare-rdr",
    "svc bind bare-rdr default ufsi://bare-fs/output",
    "svc config bare-rdr set path /bare.txt",
    "svc start bare-rdr",
    "svc stop bare-fs",
    "svc modules",
    "svc inspect kmod://ramfs",
    "svc inspect /c-memfs.cmod",
    "svc load /c-memfs.cmod --as bare-cmem",
    "svc register /c-memfs.cmod --name native-c-fs",
    "svc start native-c-fs",
    "svc providers",
    "svc register fs-reader.wasm --name native-rdr",
    "svc bind native-rdr default ufsi://native-c-fs/output",
    "svc config native-rdr set path /bare.txt",
    "svc start native-rdr",
    "svc clone native-c-fs native-c-fs-2",
    "svc register fs-reader.wasm --name clone-rdr --bind default=ufsi://native-c-fs-2/output --set path=/bare.txt --start",
    "svc stop native-c-fs-2",
    "svc stop native-c-fs",
    "svc unload bare-cmem",
    "ps",
    "exit",
    "",
])

EXPECTED = [
    "Cellaris Bare-Metal Kernel (aarch64-virt)",
    "Cellaris Service Shell (cellsh.wasm)",
    "svc — Cellaris Service Manager",
    "Granted capabilities (5):",
    "kernel.ufsi",
    "kernel.uconi",
    "demo-go",
    "/cellsh.wasm",
    "touched /bare.txt",
    "wrote 39 bytes to /bare.txt",
    "Hello from aarch64 bare-metal Cellaris!",
    "copied 39 bytes /bare.txt -> /copy.txt",
    "moved /copy.txt -> /moved.txt",
    "removed /moved.txt",
    "/moved.txt: exists=false",
    "system.arch = aarch64",
    "system.mode = bare-metal",
    "Wasm guest completed successfully!",
    "UCI Wasm guest completed successfully!",
    "UTI goroutine Wasm guest completed successfully!",
    "restarts=1",
    "UPI Wasm orchestrator completed successfully!",
    "Manifest: cellsh (/cellsh.wasm)",
    "Manifest: file-server (/file-server.wasm)",
    "created volume ufsi://barelogs",
    "bound bare-fs.logs -> ufsi://barelogs",
    "ufsi://bare-fs/output",
    "fs-reader: /bare.txt (39B) => Hello from aarch64 bare-metal Cellaris!",
    "write denied as expected (PermissionDenied)",
    "Manifest: ramfs (kmod://ramfs)",
    "Manifest: c-memfs (/c-memfs.cmod)",
    "loaded native module 'bare-cmem'",
    "ufsi://native-c-fs/output",
    "ufsi://native-c-fs-2/output",
    "native-kmod",
    "unloaded module 'bare-cmem'",
    "bye.",
    "heap used: 0 bytes",
]


def main() -> int:
    if len(sys.argv) < 2:
        print(f"usage: {sys.argv[0]} <cellaris-kernel.elf> [--hvf]", file=sys.stderr)
        return 2

    kernel_elf = sys.argv[1]
    use_hvf = "--hvf" in sys.argv[2:]

    cmd = [
        "qemu-system-aarch64",
        "-M", "virt",
        "-display", "none",
        "-monitor", "none",
        "-serial", "stdio",
        "-m", "64M",
    ]
    if use_hvf:
        cmd.extend(["-accel", "hvf", "-cpu", "host"])
    else:
        cmd.extend(["-cpu", "cortex-a57"])
    cmd.extend(["-kernel", kernel_elf])

    proc = subprocess.run(
        cmd,
        input=SCRIPT.encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
    )
    out = proc.stdout.decode("utf-8", errors="replace")
    if proc.returncode != 0:
        print(f"QEMU exited with code {proc.returncode}", file=sys.stderr)
        print(proc.stderr.decode("utf-8", errors="replace"), file=sys.stderr)
        print(out, file=sys.stderr)
        return 1

    missing = [needle for needle in EXPECTED if needle not in out]
    if missing:
        print("QEMU bare-metal smoke test FAILED; missing expected output:", file=sys.stderr)
        for m in missing:
            print(f"  - {m!r}", file=sys.stderr)
        print("\n--- Captured UART output ---\n" + out, file=sys.stderr)
        return 1

    print(f"QEMU aarch64 bare-metal smoke test PASSED ({'HVF' if use_hvf else 'TCG'}, 0 leaked heap bytes).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
