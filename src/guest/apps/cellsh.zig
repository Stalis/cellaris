//! Cellaris Service Shell (`cellsh.wasm`) — Sandboxed WebAssembly Shell via UConI v1.
//!
//! Runs as a normal kernel-managed Wasm service with zero POSIX/WASI access.
//! Interacts strictly via granted Cellaris capabilities:
//!   * UConI v1 — interactive console input/output
//!   * UPI v1   — spawn/list/wait/stop/logs for all kernel & Wasm services
//!   * UFSI v1  — file inspection/reading/writing
//!   * UCI v1   — key-value configuration management
const std = @import("std");
const cellaris = @import("cellaris_guest");
const wire = cellaris.wire;
const auth = cellaris.auth;
const upi = cellaris.upi;

var g_con: cellaris.UConIClient = undefined;
var g_upi: ?cellaris.UpiClient = null;
var g_ufsi: ?cellaris.UfsiClient = null;
var g_uci: ?cellaris.UciClient = null;

export fn _start() callconv(.c) i32 {
    g_con = cellaris.UConIClient.discover() orelse {
        cellaris.logStr("cellsh: no UConI v1 capability granted!");
        return 1;
    };
    g_upi = cellaris.UpiClient.discover();
    g_ufsi = cellaris.UfsiClient.discover();
    g_uci = cellaris.UciClient.discover();

    g_con.write("Cellaris Service Shell (cellsh.wasm) — type 'help' for commands.\n") catch return 1;

    var line_buf: [1024]u8 = undefined;
    while (true) {
        g_con.write("cellaris> ") catch break;
        const line_opt = g_con.readLine(&line_buf) catch break;
        const raw = line_opt orelse break;
        const line = std.mem.trim(u8, raw, " \t");
        if (line.len == 0 or line[0] == '#') continue;

        if (!execCommand(line)) break;
    }

    g_con.write("bye.\n") catch {};
    return 0;
}

fn ifaceName(id: wire.InterfaceId) []const u8 {
    return switch (id) {
        .auth => "auth",
        .ufsi => "ufsi",
        .uti => "uti",
        .umi => "umi",
        .uni => "uni",
        .uci => "uci",
        .upi => "upi",
        .uconi => "uconi",
        else => "unknown",
    };
}

fn tokenize(line: []const u8, out: [][]const u8) usize {
    var count: usize = 0;
    var it = std.mem.tokenizeAny(u8, line, " \t");
    while (it.next()) |tok| {
        if (count >= out.len) break;
        out[count] = tok;
        count += 1;
    }
    return count;
}

fn restAfterToken(line: []const u8, token: []const u8) []const u8 {
    const base = @intFromPtr(line.ptr);
    const end = @intFromPtr(token.ptr) + token.len;
    const off = end - base;
    if (off >= line.len) return "";
    return std.mem.trimStart(u8, line[off..], " \t");
}

fn execCommand(line: []const u8) bool {
    var toks_buf: [32][]const u8 = undefined;
    const n = tokenize(line, &toks_buf);
    if (n == 0) return true;
    const args = toks_buf[0..n];
    const cmd = args[0];

    if (std.mem.eql(u8, cmd, "exit") or std.mem.eql(u8, cmd, "quit")) {
        return false;
    } else if (std.mem.eql(u8, cmd, "help")) {
        cmdHelp();
    } else if (std.mem.eql(u8, cmd, "caps")) {
        cmdCaps();
    } else if (std.mem.eql(u8, cmd, "svc")) {
        cmdSvc(args[1..]);
    } else if (std.mem.eql(u8, cmd, "ps")) {
        svcList();
    } else if (std.mem.eql(u8, cmd, "run")) {
        g_con.write("note: use 'svc run <mod> ...' (see 'svc help')\n") catch {};
    } else if (std.mem.eql(u8, cmd, "ls")) {
        cmdLs(args[1..]);
    } else if (std.mem.eql(u8, cmd, "stat")) {
        cmdStat(args[1..]);
    } else if (std.mem.eql(u8, cmd, "cat")) {
        cmdCat(args[1..]);
    } else if (std.mem.eql(u8, cmd, "touch")) {
        cmdTouch(args[1..]);
    } else if (std.mem.eql(u8, cmd, "write")) {
        cmdWrite(line, args[1..]);
    } else if (std.mem.eql(u8, cmd, "cp")) {
        cmdCp(args[1..]);
    } else if (std.mem.eql(u8, cmd, "mv")) {
        cmdMv(args[1..]);
    } else if (std.mem.eql(u8, cmd, "rm")) {
        cmdRm(args[1..]);
    } else if (std.mem.eql(u8, cmd, "cfg")) {
        cmdCfg(line, args[1..]);
    } else {
        g_con.printFmt("unknown command: {s} (type 'help')\n", .{cmd});
    }
    return true;
}

fn cmdHelp() void {
    g_con.write(
        \\Commands:
        \\  svc <subcmd> ...                        Manage services & declarative units (see 'svc help')
        \\  ps                                      Shortcut for 'svc list'
        \\  caps                                    List granted Cellaris capabilities
        \\  ls [prefix]                             List files in UFSI (UFSI.LIST)
        \\  cat <path>                              Print file contents from UFSI
        \\  stat <path>                             Stat file in UFSI
        \\  touch <path>                            Create empty file if missing
        \\  write <path> <text...>                  Write text to file in UFSI
        \\  cp <src> <dst>                          Copy file inside UFSI
        \\  mv <src> <dst>                          Rename file (UFSI.RENAME)
        \\  rm <path>                               Remove file (UFSI.REMOVE)
        \\  cfg get|set|del|list ...                Manage UCI key-value config
        \\  exit|quit                               Exit cellsh
        \\
    ) catch {};
}

fn svcHelp() void {
    g_con.write(
        \\svc — Cellaris Service Manager (manifest-driven, backed by UPI v1 + UCI v1)
        \\  svc list | ls                           List all kernel & Wasm services
        \\  svc status <name|sid>                   Show detailed status, metrics & recent logs
        \\  svc register <mod> [--name <n>]         Register a service from its embedded manifest
        \\      [--daemon|--oneshot] [--restart <p>] [--bind <port>=<uri>[@<sc>]...]
        \\      [--set <key>=<val>...] [--start] [&]
        \\  svc clone <src> <new_id>                Clone registered service with new ID & overrides
        \\      [--daemon|--oneshot] [--restart <p>] [--bind <port>=<uri>[@<sc>]...]
        \\      [--set <key>=<val>...] [--no-start] [&]
        \\  svc inspect | show <mod | name>         Show embedded manifest, bindings & config
        \\  svc bind <svc> <port> <uri>             Wire dependency port to a provider URI
        \\      [--scope <sc>] [--rights <spec>]    Example: svc bind my-fs logs ufsi://logs
        \\  svc unbind <svc> <port>                 Remove binding for a dependency port
        \\  svc config <svc> set|get|del|list ...   Manage service config (<svc>.<key> in UCI)
        \\  svc providers                           List all service providers & default routes
        \\  svc set-default <proto> <uri>           Change default provider for <proto>://default
        \\  svc modules                             List static (kmod://) & loaded dynamic (.cmod) modules
        \\  svc load <path.cmod> [--as <name>]      Dynamically load a native .cmod kernel module
        \\  svc unload <name>                       Unload an unused dynamic .cmod kernel module
        \\  svc volume create <name>                Alias for registering & starting kmod://ramfs <name>
        \\  svc start <name> [&]                    Start a registered/defined unit
        \\  svc stop <name|sid>                     Stop a running service (UPI.STOP)
        \\  svc restart <name|sid> [&]              Restart an existing service keeping its grants
        \\  svc logs <name|sid>                     Show full captured logs of a service
        \\  svc run <mod> [--as <name>] [--daemon]  Spawn ad-hoc service directly from a .wasm binary
        \\      [--restart never|on-failure|always] [--grant <spec>...] [&]
        \\  svc units                               List registered & defined service units
        \\  svc define <name> <mod> [--daemon|--oneshot] [--restart <pol>] [--grant <spec>...]
        \\  svc enable | disable | undefine <name>  Control boot autostart or remove unit
        \\
    ) catch {};
}

fn cmdSvc(args: [][]const u8) void {
    if (args.len == 0 or std.mem.eql(u8, args[0], "help") or std.mem.eql(u8, args[0], "--help")) {
        svcHelp();
        return;
    }
    const sub = args[0];
    const rest = args[1..];
    if (std.mem.eql(u8, sub, "list") or std.mem.eql(u8, sub, "ls")) {
        svcList();
    } else if (std.mem.eql(u8, sub, "status")) {
        svcStatus(rest);
    } else if (std.mem.eql(u8, sub, "register")) {
        svcRegister(rest);
    } else if (std.mem.eql(u8, sub, "clone")) {
        svcClone(rest);
    } else if (std.mem.eql(u8, sub, "inspect") or std.mem.eql(u8, sub, "show")) {
        svcInspect(rest);
    } else if (std.mem.eql(u8, sub, "bind")) {
        svcBind(rest);
    } else if (std.mem.eql(u8, sub, "unbind")) {
        svcUnbind(rest);
    } else if (std.mem.eql(u8, sub, "config") or std.mem.eql(u8, sub, "cfg")) {
        svcConfig(rest);
    } else if (std.mem.eql(u8, sub, "providers")) {
        svcProviders();
    } else if (std.mem.eql(u8, sub, "modules") or std.mem.eql(u8, sub, "mods")) {
        svcModules();
    } else if (std.mem.eql(u8, sub, "load")) {
        svcLoad(rest);
    } else if (std.mem.eql(u8, sub, "unload")) {
        svcUnload(rest);
    } else if (std.mem.eql(u8, sub, "set-default")) {
        svcSetDefault(rest);
    } else if (std.mem.eql(u8, sub, "volume") or std.mem.eql(u8, sub, "vol")) {
        svcVolume(rest);
    } else if (std.mem.eql(u8, sub, "run")) {
        svcRun(rest);
    } else if (std.mem.eql(u8, sub, "start")) {
        svcStart(rest);
    } else if (std.mem.eql(u8, sub, "stop") or std.mem.eql(u8, sub, "kill")) {
        svcStop(rest);
    } else if (std.mem.eql(u8, sub, "restart")) {
        svcRestart(rest);
    } else if (std.mem.eql(u8, sub, "logs")) {
        svcLogs(rest);
    } else if (std.mem.eql(u8, sub, "units")) {
        svcUnits();
    } else if (std.mem.eql(u8, sub, "define")) {
        svcDefine(rest);
    } else if (std.mem.eql(u8, sub, "enable")) {
        svcSetEnabled(rest, true);
    } else if (std.mem.eql(u8, sub, "disable")) {
        svcSetEnabled(rest, false);
    } else if (std.mem.eql(u8, sub, "undefine") or std.mem.eql(u8, sub, "rm")) {
        svcUndefine(rest);
    } else {
        g_con.printFmt("svc: unknown subcommand '{s}' (try 'svc help')\n", .{sub});
    }
}

fn cmdCaps() void {
    const count = cellaris.abi.cap_count();
    g_con.printFmt("Granted capabilities ({d}):\n", .{count});
    var pbuf: [64]u8 = undefined;
    var id: i32 = 1;
    while (id <= count) : (id += 1) {
        if (cellaris.getCapInfo(id)) |info| {
            const port = cellaris.getCapPort(id, &pbuf) orelse "default";
            g_con.printFmt("  cap {d}: {s}/v{d} (port={s})\n", .{ id, ifaceName(info.interface), info.version, port });
        }
    }
}

fn resolveServiceId(proc: cellaris.UpiClient, target: []const u8) ?upi.ServiceId {
    if (std.fmt.parseInt(u64, target, 10)) |num| {
        return if (num > 0) num else null;
    } else |_| {}

    var buf: [4096]u8 = undefined;
    const list = proc.list(&buf) catch return null;
    var found: ?upi.ServiceId = null;
    var it = list.iterator();
    while (it.next()) |s| {
        if (std.mem.eql(u8, s.name, target)) {
            found = s.id; // Prefer the most recent instance with this name
        }
    }
    return found;
}

fn svcList() void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    var buf: [4096]u8 = undefined;
    const list = proc.list(&buf) catch |err| {
        g_con.printFmt("svc list error: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.write("ID   KIND     STATE     EXIT  G    RST  NAME             MODULE\n") catch {};
    var it = list.iterator();
    while (it.next()) |s| {
        g_con.printFmt("{d:<4} {s:<8} {s:<9} {d:<5} {d:<4} {d:<4} {s:<16} {s}\n", .{
            s.id,
            @tagName(s.kind),
            @tagName(s.state),
            s.exit_code,
            s.goroutines,
            s.restarts,
            s.name,
            s.module_path,
        });
    }
}

fn svcStatus(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: svc status <name|sid>\n") catch {};
        return;
    }
    const sid = resolveServiceId(proc, args[0]) orelse {
        g_con.printFmt("svc status: service '{s}' not found\n", .{args[0]});
        return;
    };
    var ibuf: [1024]u8 = undefined;
    const info = proc.info(sid, &ibuf) catch |err| {
        g_con.printFmt("svc status error: {s}\n", .{@errorName(err)});
        return;
    };
    const bullet: []const u8 = switch (info.state) {
        .running, .starting => "*",
        .exited => "o",
        .failed, .killed => "x",
    };
    g_con.printFmt("{s} {s} (sid={d})\n", .{ bullet, info.name, info.id });
    g_con.printFmt("   Kind:    {s} (restart={s}, restarts={d})\n", .{
        @tagName(info.kind),
        @tagName(info.restart_policy),
        info.restarts,
    });
    g_con.printFmt("   State:   {s} (exit={d})\n", .{ @tagName(info.state), info.exit_code });
    g_con.printFmt("   Module:  {s}\n", .{info.module_path});
    g_con.printFmt("   Metrics: goroutines={d} insns={d} peak_mem={d} B\n", .{
        info.goroutines,
        info.instructions,
        info.peak_mem_bytes,
    });

    // Show tail of recent logs (like `systemctl status`)
    var lbuf: [2048]u8 = undefined;
    if (proc.logs(sid, 0, &lbuf)) |lg| {
        if (lg.data.len > 0) {
            g_con.write("   Logs:\n") catch {};
            var line_it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, lg.data, "\n"), '\n');
            while (line_it.next()) |l| {
                g_con.printFmt("     {s}\n", .{l});
            }
        }
    } else |_| {}
}

fn parseRightsTag(tag: []const u8) auth.Rights {
    if (std.mem.eql(u8, tag, "ro")) return auth.Rights.read_only;
    if (std.mem.eql(u8, tag, "all")) return auth.Rights.all;
    return auth.Rights.read_write;
}

fn parseRestartPolicy(s: []const u8) ?upi.RestartPolicy {
    if (std.mem.eql(u8, s, "never")) return .never;
    if (std.mem.eql(u8, s, "on-failure") or std.mem.eql(u8, s, "on_failure")) return .on_failure;
    if (std.mem.eql(u8, s, "always")) return .always;
    return null;
}

fn restartPolicyName(p: upi.RestartPolicy) []const u8 {
    return switch (p) {
        .never => "never",
        .on_failure => "on-failure",
        .always => "always",
    };
}

fn parseGrantSpec(spec: []const u8) ?upi.CapGrant {
    if (std.mem.eql(u8, spec, "ufsi")) return .{ .interface = .ufsi, .rights = auth.Rights.read_write, .scope = "*" };
    if (std.mem.startsWith(u8, spec, "ufsi:")) {
        const rest = spec["ufsi:".len..];
        if (std.mem.eql(u8, rest, "ro") or std.mem.eql(u8, rest, "rw") or std.mem.eql(u8, rest, "all")) {
            return .{ .interface = .ufsi, .rights = parseRightsTag(rest), .scope = "*" };
        }
        if (std.mem.lastIndexOfScalar(u8, rest, ':')) |colon| {
            return .{ .interface = .ufsi, .scope = rest[0..colon], .rights = parseRightsTag(rest[colon + 1 ..]) };
        }
        return .{ .interface = .ufsi, .scope = rest, .rights = auth.Rights.read_write };
    }
    if (std.mem.eql(u8, spec, "upi")) return .{ .interface = .upi, .rights = auth.Rights.all, .scope = "*" };
    if (std.mem.startsWith(u8, spec, "upi:")) {
        return .{ .interface = .upi, .rights = parseRightsTag(spec["upi:".len..]), .scope = "*" };
    }
    if (std.mem.eql(u8, spec, "uconi")) return .{ .interface = .uconi, .rights = auth.Rights.read_write, .scope = "*" };
    if (std.mem.startsWith(u8, spec, "uci:")) {
        const rest = spec["uci:".len..];
        if (std.mem.lastIndexOfScalar(u8, rest, ':')) |colon| {
            return .{ .interface = .uci, .scope = rest[0..colon], .rights = parseRightsTag(rest[colon + 1 ..]) };
        }
        return .{ .interface = .uci, .scope = rest, .rights = auth.Rights.read_write };
    }
    if (std.mem.startsWith(u8, spec, "uni:")) {
        const rest = spec["uni:".len..];
        return .{ .interface = .uni, .scope = rest, .rights = auth.Rights.read_write };
    }
    return null;
}

fn defaultNameFromModule(mod_path: []const u8) []const u8 {
    const trimmed = if (mod_path.len > 0 and mod_path[0] == '/') mod_path[1..] else mod_path;
    if (std.mem.endsWith(u8, trimmed, ".wasm")) return trimmed[0 .. trimmed.len - 5];
    return trimmed;
}

fn waitAndReport(proc: cellaris.UpiClient, sid: upi.ServiceId) void {
    const res = proc.wait(sid) catch |err| {
        g_con.printFmt("wait failed: {s}\n", .{@errorName(err)});
        return;
    };
    var lbuf: [2048]u8 = undefined;
    if (proc.logs(sid, 0, &lbuf)) |lg| {
        if (lg.data.len > 0) g_con.write(lg.data) catch {};
    } else |_| {}
    g_con.printFmt("[sid={d} {s} code={d} goroutines={d} insns={d}]\n", .{
        sid, @tagName(res.state), res.exit_code, res.goroutines, res.instructions,
    });
}

fn svcRun(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len == 0) {
        g_con.write("usage: svc run <module_path> [--as <name>] [--daemon] [--restart <pol>] [--grant <spec>...] [&]\n") catch {};
        return;
    }

    const mod_path = args[0];
    var name: []const u8 = defaultNameFromModule(mod_path);
    var kind: upi.ServiceKind = .oneshot;
    var restart_override: ?upi.RestartPolicy = null;
    var background = false;
    var grants_buf: [upi.max_grants]upi.CapGrant = undefined;
    var grant_count: usize = 0;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--as") and i + 1 < args.len) {
            i += 1;
            name = args[i];
        } else if (std.mem.eql(u8, a, "--daemon")) {
            kind = .daemon;
            background = true;
        } else if (std.mem.eql(u8, a, "--oneshot")) {
            kind = .oneshot;
        } else if (std.mem.eql(u8, a, "--restart") and i + 1 < args.len) {
            i += 1;
            restart_override = parseRestartPolicy(args[i]) orelse {
                g_con.printFmt("error: invalid restart policy '{s}'\n", .{args[i]});
                return;
            };
        } else if (std.mem.eql(u8, a, "&")) {
            background = true;
        } else if (std.mem.eql(u8, a, "--grant") and i + 1 < args.len) {
            i += 1;
            if (grant_count >= upi.max_grants) {
                g_con.write("error: too many grants\n") catch {};
                return;
            }
            const g = parseGrantSpec(args[i]) orelse {
                g_con.printFmt("error: invalid grant spec '{s}'\n", .{args[i]});
                return;
            };
            grants_buf[grant_count] = g;
            grant_count += 1;
        } else {
            g_con.printFmt("error: unknown flag '{s}'\n", .{a});
            return;
        }
    }

    const restart_pol = restart_override orelse (if (kind == .daemon) upi.RestartPolicy.on_failure else upi.RestartPolicy.never);
    const sid = proc.spawn(.{
        .kind = kind,
        .restart_policy = restart_pol,
        .fuel = 0,
        .name = name,
        .module_path = mod_path,
        .grants = grants_buf[0..grant_count],
    }) catch |err| {
        g_con.printFmt("svc run failed: {s}\n", .{@errorName(err)});
        return;
    };

    if (background) {
        g_con.printFmt("[started sid={d} name={s} kind={s} restart={s}]\n", .{
            sid, name, @tagName(kind), restartPolicyName(restart_pol),
        });
        return;
    }

    waitAndReport(proc, sid);
}

fn svcStop(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: svc stop <name|sid>\n") catch {};
        return;
    }
    const sid = resolveServiceId(proc, args[0]) orelse {
        g_con.printFmt("svc stop: service '{s}' not found\n", .{args[0]});
        return;
    };
    proc.stop(sid) catch |err| {
        g_con.printFmt("svc stop error: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.printFmt("stop requested for {s} (sid={d})\n", .{ args[0], sid });
}

fn svcRestart(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: svc restart <name|sid> [&]\n") catch {};
        return;
    }
    const background = args.len >= 2 and std.mem.eql(u8, args[1], "&");
    const sid = resolveServiceId(proc, args[0]) orelse {
        g_con.printFmt("svc restart: service '{s}' not found\n", .{args[0]});
        return;
    };
    var ibuf: [1024]u8 = undefined;
    const prev_info = proc.info(sid, &ibuf) catch null;

    proc.restart(sid) catch |err| {
        g_con.printFmt("svc restart error: {s}\n", .{@errorName(err)});
        return;
    };

    if (!background and prev_info != null and prev_info.?.kind == .oneshot) {
        waitAndReport(proc, sid);
    } else {
        g_con.printFmt("restarted {s} (sid={d})\n", .{ args[0], sid });
    }
}

fn svcLogs(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: svc logs <name|sid>\n") catch {};
        return;
    }
    const sid = resolveServiceId(proc, args[0]) orelse {
        g_con.printFmt("svc logs: service '{s}' not found\n", .{args[0]});
        return;
    };
    var lbuf: [4096]u8 = undefined;
    const lg = proc.logs(sid, 0, &lbuf) catch |err| {
        g_con.printFmt("svc logs error: {s}\n", .{@errorName(err)});
        return;
    };
    if (lg.data.len == 0) {
        g_con.write("(no logs)\n") catch {};
    } else {
        g_con.write(lg.data) catch {};
    }
}

fn svcDefine(args: [][]const u8) void {
    const cfg = g_uci orelse {
        g_con.write("error: no UCI capability\n") catch {};
        return;
    };
    if (args.len < 2) {
        g_con.write("usage: svc define <name> <module> [--daemon|--oneshot] [--restart <pol>] [--grant <spec>...]\n") catch {};
        return;
    }
    const name = args[0];
    const mod_path = args[1];
    var kind: upi.ServiceKind = .daemon;
    var restart_override: ?upi.RestartPolicy = null;
    var grants_joined: [512]u8 = undefined;
    var grants_len: usize = 0;

    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--daemon")) {
            kind = .daemon;
        } else if (std.mem.eql(u8, a, "--oneshot")) {
            kind = .oneshot;
        } else if (std.mem.eql(u8, a, "--restart") and i + 1 < args.len) {
            i += 1;
            restart_override = parseRestartPolicy(args[i]) orelse {
                g_con.printFmt("error: invalid restart policy '{s}'\n", .{args[i]});
                return;
            };
        } else if (std.mem.eql(u8, a, "--grant") and i + 1 < args.len) {
            i += 1;
            if (parseGrantSpec(args[i]) == null) {
                g_con.printFmt("error: invalid grant spec '{s}'\n", .{args[i]});
                return;
            }
            if (grants_len > 0) {
                if (grants_len >= grants_joined.len) return;
                grants_joined[grants_len] = ',';
                grants_len += 1;
            }
            if (grants_len + args[i].len > grants_joined.len) return;
            @memcpy(grants_joined[grants_len..][0..args[i].len], args[i]);
            grants_len += args[i].len;
        } else {
            g_con.printFmt("error: unknown flag '{s}'\n", .{a});
            return;
        }
    }

    const restart_pol = restart_override orelse (if (kind == .daemon) upi.RestartPolicy.on_failure else upi.RestartPolicy.never);
    var kbuf: [128]u8 = undefined;

    const k_mod = std.fmt.bufPrint(&kbuf, "svc.{s}.module", .{name}) catch return;
    cfg.set(k_mod, mod_path) catch |err| {
        g_con.printFmt("svc define error: {s}\n", .{@errorName(err)});
        return;
    };
    const k_kind = std.fmt.bufPrint(&kbuf, "svc.{s}.kind", .{name}) catch return;
    cfg.set(k_kind, @tagName(kind)) catch {};
    const k_rst = std.fmt.bufPrint(&kbuf, "svc.{s}.restart", .{name}) catch return;
    cfg.set(k_rst, restartPolicyName(restart_pol)) catch {};
    const k_gr = std.fmt.bufPrint(&kbuf, "svc.{s}.grants", .{name}) catch return;
    if (grants_len > 0) {
        cfg.set(k_gr, grants_joined[0..grants_len]) catch {};
    } else {
        _ = cfg.delete(k_gr) catch {};
    }
    const k_en = std.fmt.bufPrint(&kbuf, "svc.{s}.enabled", .{name}) catch return;
    var tmp: [16]u8 = undefined;
    if ((cfg.get(k_en, &tmp) catch null) == null) {
        cfg.set(k_en, "false") catch {};
    }

    g_con.printFmt("defined unit '{s}' ({s}, kind={s}, restart={s})\n", .{
        name, mod_path, @tagName(kind), restartPolicyName(restart_pol),
    });
}

fn normalizeModPath(raw: []const u8, buf: []u8) []const u8 {
    if (std.mem.startsWith(u8, raw, "kmod://")) return raw;
    if (raw.len > 0 and raw[0] == '/') return raw;
    return std.fmt.bufPrint(buf, "/{s}", .{raw}) catch raw;
}

const InlineBind = struct {
    port: []const u8,
    uri: []const u8,
    scope: []const u8,
};

const InlineSet = struct {
    key: []const u8,
    val: []const u8,
};

fn parseInlineBind(spec: []const u8) ?InlineBind {
    const eq = std.mem.indexOfScalar(u8, spec, '=') orelse return null;
    const port = spec[0..eq];
    const rhs = spec[eq + 1 ..];
    if (port.len == 0 or rhs.len == 0) return null;
    if (std.mem.indexOfScalar(u8, rhs, '@')) |at| {
        const uri = rhs[0..at];
        const sc = rhs[at + 1 ..];
        if (uri.len == 0 or sc.len == 0) return null;
        return .{ .port = port, .uri = uri, .scope = sc };
    }
    return .{ .port = port, .uri = rhs, .scope = "*" };
}

fn parseInlineSet(spec: []const u8) ?InlineSet {
    const eq = std.mem.indexOfScalar(u8, spec, '=') orelse return null;
    const key = spec[0..eq];
    if (key.len == 0) return null;
    return .{ .key = key, .val = spec[eq + 1 ..] };
}

fn applyInlineOverridesAndStart(
    proc: cellaris.UpiClient,
    svc_name: []const u8,
    binds: []const InlineBind,
    sets: []const InlineSet,
    do_start: bool,
    background_flag: bool,
) void {
    var bbuf: [1024]u8 = undefined;
    for (binds) |b| {
        const out = proc.bind(.{
            .service_name = svc_name,
            .port_name = b.port,
            .target_uri = b.uri,
            .scope = b.scope,
        }, &bbuf) catch |err| {
            g_con.printFmt("bind {s}.{s} -> {s} failed: {s}\n", .{ svc_name, b.port, b.uri, @errorName(err) });
            return;
        };
        g_con.write(out) catch {};
    }

    if (sets.len > 0) {
        const cfg = g_uci orelse {
            g_con.write("error: no UCI capability for --set\n") catch {};
            return;
        };
        var kbuf: [128]u8 = undefined;
        for (sets) |kv| {
            const full_k = std.fmt.bufPrint(&kbuf, "{s}.{s}", .{ svc_name, kv.key }) catch continue;
            cfg.set(full_k, kv.val) catch |err| {
                g_con.printFmt("set {s} failed: {s}\n", .{ full_k, @errorName(err) });
                return;
            };
            g_con.printFmt("{s} = {s}\n", .{ full_k, kv.val });
        }
    }

    if (!do_start) return;

    const sid = proc.startUnit(svc_name) catch |err| {
        g_con.printFmt("start '{s}' failed: {s} (check 'svc inspect {s}' for unbound required ports)\n", .{
            svc_name, @errorName(err), svc_name,
        });
        return;
    };
    var ibuf: [1024]u8 = undefined;
    const info = proc.info(sid, &ibuf) catch null;
    if (background_flag or (info != null and info.?.kind == .daemon)) {
        g_con.printFmt("[started service={s} sid={d} kind={s}]\n", .{
            svc_name,
            sid,
            if (info) |inf| @tagName(inf.kind) else "daemon",
        });
    } else {
        waitAndReport(proc, sid);
    }
}

fn svcRegister(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: svc register <module> [--name <name>] [--daemon|--oneshot] [--restart <pol>] [--bind <port>=<uri>[@<sc>]...] [--set <k>=<v>...] [--start] [&]\n") catch {};
        return;
    }

    var path_buf: [upi.max_module_len]u8 = undefined;
    const mod_path = normalizeModPath(args[0], &path_buf);
    var name: []const u8 = defaultNameFromModule(mod_path);
    var kind_hint: u8 = 0;
    var restart_hint: u8 = 0;
    var do_start = false;
    var background = false;
    var binds_buf: [upi.max_grants]InlineBind = undefined;
    var bind_count: usize = 0;
    var sets_buf: [16]InlineSet = undefined;
    var set_count: usize = 0;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if ((std.mem.eql(u8, a, "--name") or std.mem.eql(u8, a, "--as")) and i + 1 < args.len) {
            i += 1;
            name = args[i];
        } else if (std.mem.eql(u8, a, "--oneshot")) {
            kind_hint = 1;
        } else if (std.mem.eql(u8, a, "--daemon")) {
            kind_hint = 2;
        } else if (std.mem.eql(u8, a, "--start")) {
            do_start = true;
        } else if (std.mem.eql(u8, a, "&")) {
            background = true;
        } else if (std.mem.eql(u8, a, "--bind") and i + 1 < args.len) {
            i += 1;
            if (bind_count >= binds_buf.len) {
                g_con.write("error: too many --bind overrides\n") catch {};
                return;
            }
            binds_buf[bind_count] = parseInlineBind(args[i]) orelse {
                g_con.printFmt("error: invalid --bind '{s}' (expected <port>=<uri>[@<scope>])\n", .{args[i]});
                return;
            };
            bind_count += 1;
        } else if (std.mem.eql(u8, a, "--set") and i + 1 < args.len) {
            i += 1;
            if (set_count >= sets_buf.len) {
                g_con.write("error: too many --set overrides\n") catch {};
                return;
            }
            sets_buf[set_count] = parseInlineSet(args[i]) orelse {
                g_con.printFmt("error: invalid --set '{s}' (expected <key>=<value>)\n", .{args[i]});
                return;
            };
            set_count += 1;
        } else if (std.mem.eql(u8, a, "--restart") and i + 1 < args.len) {
            i += 1;
            const rp = parseRestartPolicy(args[i]) orelse {
                g_con.printFmt("error: invalid restart policy '{s}'\n", .{args[i]});
                return;
            };
            restart_hint = switch (rp) {
                .never => 1,
                .on_failure => 2,
                .always => 3,
            };
        } else {
            g_con.printFmt("error: unknown flag '{s}'\n", .{a});
            return;
        }
    }

    var out_buf: [4096]u8 = undefined;
    const summary = proc.register(.{
        .kind_hint = kind_hint,
        .restart_hint = restart_hint,
        .name = name,
        .module_path = mod_path,
    }, &out_buf) catch |err| {
        g_con.printFmt("svc register failed: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.write(summary) catch {};

    applyInlineOverridesAndStart(proc, name, binds_buf[0..bind_count], sets_buf[0..set_count], do_start, background);
}

fn svcClone(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 2) {
        g_con.write("usage: svc clone <source_service> <new_id> [--daemon|--oneshot] [--restart <pol>] [--bind <port>=<uri>[@<sc>]...] [--set <k>=<v>...] [--no-start] [&]\n") catch {};
        return;
    }

    const src_name = args[0];
    const new_name = args[1];
    var kind_hint: u8 = 0;
    var restart_hint: u8 = 0;
    var do_start = true;
    var background = false;
    var binds_buf: [upi.max_grants]InlineBind = undefined;
    var bind_count: usize = 0;
    var sets_buf: [16]InlineSet = undefined;
    var set_count: usize = 0;

    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--oneshot")) {
            kind_hint = 1;
        } else if (std.mem.eql(u8, a, "--daemon")) {
            kind_hint = 2;
        } else if (std.mem.eql(u8, a, "--no-start")) {
            do_start = false;
        } else if (std.mem.eql(u8, a, "--start")) {
            do_start = true;
        } else if (std.mem.eql(u8, a, "&")) {
            background = true;
        } else if (std.mem.eql(u8, a, "--bind") and i + 1 < args.len) {
            i += 1;
            if (bind_count >= binds_buf.len) {
                g_con.write("error: too many --bind overrides\n") catch {};
                return;
            }
            binds_buf[bind_count] = parseInlineBind(args[i]) orelse {
                g_con.printFmt("error: invalid --bind '{s}' (expected <port>=<uri>[@<scope>])\n", .{args[i]});
                return;
            };
            bind_count += 1;
        } else if (std.mem.eql(u8, a, "--set") and i + 1 < args.len) {
            i += 1;
            if (set_count >= sets_buf.len) {
                g_con.write("error: too many --set overrides\n") catch {};
                return;
            }
            sets_buf[set_count] = parseInlineSet(args[i]) orelse {
                g_con.printFmt("error: invalid --set '{s}' (expected <key>=<value>)\n", .{args[i]});
                return;
            };
            set_count += 1;
        } else if (std.mem.eql(u8, a, "--restart") and i + 1 < args.len) {
            i += 1;
            const rp = parseRestartPolicy(args[i]) orelse {
                g_con.printFmt("error: invalid restart policy '{s}'\n", .{args[i]});
                return;
            };
            restart_hint = switch (rp) {
                .never => 1,
                .on_failure => 2,
                .always => 3,
            };
        } else {
            g_con.printFmt("error: unknown flag '{s}'\n", .{a});
            return;
        }
    }

    var out_buf: [4096]u8 = undefined;
    const summary = proc.cloneUnit(.{
        .kind_hint = kind_hint,
        .restart_hint = restart_hint,
        .source_name = src_name,
        .new_name = new_name,
    }, &out_buf) catch |err| {
        g_con.printFmt("svc clone failed: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.write(summary) catch {};

    applyInlineOverridesAndStart(proc, new_name, binds_buf[0..bind_count], sets_buf[0..set_count], do_start, background);
}

fn svcInspect(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: svc inspect <module.wasm | service_name>\n") catch {};
        return;
    }
    var path_buf: [upi.max_module_len]u8 = undefined;
    const target = if ((std.mem.endsWith(u8, args[0], ".wasm") or std.mem.endsWith(u8, args[0], ".cmod")) and
        !std.mem.startsWith(u8, args[0], "kmod://") and args[0][0] != '/')
        normalizeModPath(args[0], &path_buf)
    else
        args[0];

    var out_buf: [4096]u8 = undefined;
    const summary = proc.inspect(target, &out_buf) catch |err| {
        g_con.printFmt("svc inspect failed: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.write(summary) catch {};

    // For registered services, also display any `<name>.*` keys configured in UCI.
    if (target.len > 0 and target[0] != '/') {
        if (g_uci) |cfg| {
            var pfx_buf: [96]u8 = undefined;
            if (std.fmt.bufPrint(&pfx_buf, "{s}.", .{target})) |pfx| {
                var lbuf: [1024]u8 = undefined;
                if (cfg.list(pfx, &lbuf)) |kl| {
                    if (kl.count > 0) {
                        g_con.write("  Config:\n") catch {};
                        var it = kl.iterator();
                        while (it.next()) |k| {
                            var vbuf: [256]u8 = undefined;
                            const v = (cfg.get(k, &vbuf) catch null) orelse "";
                            g_con.printFmt("    - {s} = {s}\n", .{ k[pfx.len..], v });
                        }
                    }
                } else |_| {}
            } else |_| {}
        }
    }
}

fn svcBind(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 3) {
        g_con.write("usage: svc bind <service> <port> <target_uri> [--scope <scope>] [--rights <ro|rw|all|rwdlpsc>]\n") catch {};
        return;
    }
    const svc_name = args[0];
    const port_name = args[1];
    const target_uri = args[2];
    var scope: []const u8 = "*";
    var rights_override: u16 = 0;

    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--scope") and i + 1 < args.len) {
            i += 1;
            scope = args[i];
        } else if (std.mem.eql(u8, a, "--rights") and i + 1 < args.len) {
            i += 1;
            const r = if (std.mem.eql(u8, args[i], "ro"))
                auth.Rights.read_only
            else if (std.mem.eql(u8, args[i], "rw"))
                auth.Rights.read_write
            else if (std.mem.eql(u8, args[i], "all"))
                auth.Rights.all
            else
                auth.Rights.parseString(args[i]) catch {
                    g_con.printFmt("error: invalid rights '{s}'\n", .{args[i]});
                    return;
                };
            rights_override = r.toInt();
        } else {
            g_con.printFmt("error: unknown flag '{s}'\n", .{a});
            return;
        }
    }

    var out_buf: [1024]u8 = undefined;
    const summary = proc.bind(.{
        .service_name = svc_name,
        .port_name = port_name,
        .target_uri = target_uri,
        .scope = scope,
        .rights_override = rights_override,
    }, &out_buf) catch |err| {
        g_con.printFmt("svc bind failed: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.write(summary) catch {};
}

fn svcUnbind(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 2) {
        g_con.write("usage: svc unbind <service> <port>\n") catch {};
        return;
    }
    proc.unbind(args[0], args[1]) catch |err| {
        g_con.printFmt("svc unbind failed: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.printFmt("unbound {s}.{s}\n", .{ args[0], args[1] });
}

fn svcConfig(args: [][]const u8) void {
    const cfg = g_uci orelse {
        g_con.write("error: no UCI capability\n") catch {};
        return;
    };
    if (args.len < 2) {
        g_con.write("usage: svc config <service> set <key> <val...> | get <key> | del <key> | list\n") catch {};
        return;
    }
    const svc_name = args[0];
    const sub = args[1];
    var kbuf: [128]u8 = undefined;

    if (std.mem.eql(u8, sub, "set") and args.len >= 4) {
        const full_key = std.fmt.bufPrint(&kbuf, "{s}.{s}", .{ svc_name, args[2] }) catch return;
        var vbuf: [512]u8 = undefined;
        var vlen: usize = 0;
        for (args[3..], 0..) |part, idx| {
            if (idx > 0 and vlen < vbuf.len) {
                vbuf[vlen] = ' ';
                vlen += 1;
            }
            const n = @min(part.len, vbuf.len - vlen);
            @memcpy(vbuf[vlen..][0..n], part[0..n]);
            vlen += n;
        }
        cfg.set(full_key, vbuf[0..vlen]) catch |err| {
            g_con.printFmt("svc config set failed: {s}\n", .{@errorName(err)});
            return;
        };
        g_con.printFmt("{s} = {s}\n", .{ full_key, vbuf[0..vlen] });
    } else if (std.mem.eql(u8, sub, "get") and args.len >= 3) {
        const full_key = std.fmt.bufPrint(&kbuf, "{s}.{s}", .{ svc_name, args[2] }) catch return;
        var vbuf: [512]u8 = undefined;
        if (cfg.get(full_key, &vbuf) catch null) |v| {
            g_con.printFmt("{s} = {s}\n", .{ full_key, v });
        } else {
            g_con.printFmt("{s}: (not set)\n", .{full_key});
        }
    } else if (std.mem.eql(u8, sub, "del") and args.len >= 3) {
        const full_key = std.fmt.bufPrint(&kbuf, "{s}.{s}", .{ svc_name, args[2] }) catch return;
        const deleted = cfg.delete(full_key) catch |err| {
            g_con.printFmt("svc config del failed: {s}\n", .{@errorName(err)});
            return;
        };
        g_con.printFmt("{s}: {s}\n", .{ full_key, if (deleted) "deleted" else "not found" });
    } else if (std.mem.eql(u8, sub, "list")) {
        const pfx = std.fmt.bufPrint(&kbuf, "{s}.", .{svc_name}) catch return;
        var lbuf: [2048]u8 = undefined;
        const kl = cfg.list(pfx, &lbuf) catch |err| {
            g_con.printFmt("svc config list failed: {s}\n", .{@errorName(err)});
            return;
        };
        if (kl.count == 0) {
            g_con.printFmt("(no config keys for '{s}')\n", .{svc_name});
            return;
        }
        var it = kl.iterator();
        while (it.next()) |k| {
            var vbuf: [256]u8 = undefined;
            const v = (cfg.get(k, &vbuf) catch null) orelse "";
            g_con.printFmt("  {s} = {s}\n", .{ k[pfx.len..], v });
        }
    } else {
        g_con.write("usage: svc config <service> set <key> <val...> | get <key> | del <key> | list\n") catch {};
    }
}

fn svcProviders() void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    var out_buf: [4096]u8 = undefined;
    const table = proc.providers(&out_buf) catch |err| {
        g_con.printFmt("svc providers failed: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.write(table) catch {};
}

fn svcSetDefault(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 2) {
        g_con.write("usage: svc set-default <proto> <target_uri>\n") catch {};
        return;
    }
    const iface = wire.InterfaceId.fromName(args[0]) orelse {
        g_con.printFmt("error: unknown protocol '{s}'\n", .{args[0]});
        return;
    };
    proc.setDefault(iface, args[1]) catch |err| {
        g_con.printFmt("svc set-default failed: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.printFmt("default {s}://default -> {s}\n", .{ args[0], args[1] });
}

fn svcModules() void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    var out_buf: [4096]u8 = undefined;
    const table = proc.listModules(&out_buf) catch |err| {
        g_con.printFmt("svc modules failed: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.write(table) catch {};
}

fn svcLoad(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: svc load <path.cmod> [--as <name>]\n") catch {};
        return;
    }
    var path_buf: [upi.max_module_len]u8 = undefined;
    const path = normalizeModPath(args[0], &path_buf);
    var alias: []const u8 = "";
    if (args.len >= 3 and (std.mem.eql(u8, args[1], "--as") or std.mem.eql(u8, args[1], "--name"))) {
        alias = args[2];
    }
    var out_buf: [2048]u8 = undefined;
    const summary = proc.loadModule(path, alias, &out_buf) catch |err| {
        g_con.printFmt("svc load failed: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.write(summary) catch {};
}

fn svcUnload(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: svc unload <name>\n") catch {};
        return;
    }
    proc.unloadModule(args[0]) catch |err| {
        g_con.printFmt("svc unload failed: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.printFmt("unloaded module '{s}'\n", .{args[0]});
}

fn svcVolume(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 2 or !std.mem.eql(u8, args[0], "create")) {
        g_con.write("usage: svc volume create <name>\n") catch {};
        return;
    }
    // Convenience alias over `svc register kmod://ramfs --name <name>` + `svc start <name>`.
    var out_buf: [1024]u8 = undefined;
    _ = proc.register(.{
        .kind_hint = 2,
        .restart_hint = 2,
        .name = args[1],
        .module_path = "kmod://ramfs",
    }, &out_buf) catch |err| {
        g_con.printFmt("svc volume create failed: {s}\n", .{@errorName(err)});
        return;
    };
    _ = proc.startUnit(args[1]) catch |err| {
        g_con.printFmt("svc volume start failed: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.printFmt("created volume ufsi://{s} (via kmod://ramfs)\n", .{args[1]});
}

fn svcStart(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: svc start <unit_name> [&]\n") catch {};
        return;
    }
    const name = args[0];
    const background_flag = args.len >= 2 and std.mem.eql(u8, args[1], "&");

    // 0. Check kernel manifest-registered services first (`svc register`)
    if (proc.startUnit(name)) |sid| {
        var ibuf: [1024]u8 = undefined;
        const info = proc.info(sid, &ibuf) catch null;
        if (background_flag or (info != null and info.?.kind == .daemon)) {
            g_con.printFmt("[started service={s} sid={d} kind={s}]\n", .{
                name,
                sid,
                if (info) |inf| @tagName(inf.kind) else "daemon",
            });
        } else {
            waitAndReport(proc, sid);
        }
        return;
    } else |err| {
        if (err != error.NotFound) {
            g_con.printFmt("svc start failed for '{s}': {s} (check 'svc inspect {s}' for unbound required ports)\n", .{
                name, @errorName(err), name,
            });
            return;
        }
    }

    // 1. Check for a legacy declarative unit definition in UCI (`svc.<name>.module`)
    if (g_uci) |cfg| {
        var kbuf: [128]u8 = undefined;
        var mod_buf: [upi.max_module_len]u8 = undefined;
        const k_mod = std.fmt.bufPrint(&kbuf, "svc.{s}.module", .{name}) catch return;
        if (cfg.get(k_mod, &mod_buf) catch null) |mod_path| {
            var kind_buf: [32]u8 = undefined;
            const k_kind = std.fmt.bufPrint(&kbuf, "svc.{s}.kind", .{name}) catch return;
            const kind_str = (cfg.get(k_kind, &kind_buf) catch null) orelse "daemon";
            const kind: upi.ServiceKind = if (std.mem.eql(u8, kind_str, "oneshot")) .oneshot else .daemon;

            var rst_buf: [32]u8 = undefined;
            const k_rst = std.fmt.bufPrint(&kbuf, "svc.{s}.restart", .{name}) catch return;
            const rst_str = (cfg.get(k_rst, &rst_buf) catch null) orelse (if (kind == .daemon) "on-failure" else "never");
            const restart_pol = parseRestartPolicy(rst_str) orelse .on_failure;

            var gr_buf: [512]u8 = undefined;
            const k_gr = std.fmt.bufPrint(&kbuf, "svc.{s}.grants", .{name}) catch return;
            const gr_str = (cfg.get(k_gr, &gr_buf) catch null) orelse "";

            var grants_arr: [upi.max_grants]upi.CapGrant = undefined;
            var g_count: usize = 0;
            var it = std.mem.tokenizeAny(u8, gr_str, ", \t");
            while (it.next()) |spec| {
                if (g_count >= upi.max_grants) break;
                if (parseGrantSpec(spec)) |g| {
                    grants_arr[g_count] = g;
                    g_count += 1;
                }
            }

            const sid = proc.spawn(.{
                .kind = kind,
                .restart_policy = restart_pol,
                .fuel = 0,
                .name = name,
                .module_path = mod_path,
                .grants = grants_arr[0..g_count],
            }) catch |err| {
                g_con.printFmt("svc start failed: {s}\n", .{@errorName(err)});
                return;
            };

            if (kind == .daemon or background_flag) {
                g_con.printFmt("[started unit={s} sid={d} kind={s} restart={s}]\n", .{
                    name, sid, @tagName(kind), restartPolicyName(restart_pol),
                });
            } else {
                waitAndReport(proc, sid);
            }
            return;
        }
    }

    // 2. Fallback: if a service with this name/ID already exists in the kernel table, restart it.
    if (resolveServiceId(proc, name)) |sid| {
        proc.restart(sid) catch |err| {
            g_con.printFmt("svc start error: {s}\n", .{@errorName(err)});
            return;
        };
        g_con.printFmt("started existing service {s} (sid={d})\n", .{ name, sid });
        return;
    }

    g_con.printFmt("svc start: unit '{s}' not found (use 'svc define' or 'svc run')\n", .{name});
}

fn svcUnits() void {
    const cfg = g_uci orelse {
        g_con.write("error: no UCI capability\n") catch {};
        return;
    };
    var lbuf: [2048]u8 = undefined;
    const kl = cfg.list("svc.", &lbuf) catch |err| {
        g_con.printFmt("svc units error: {s}\n", .{@errorName(err)});
        return;
    };
    var found_any = false;
    var it = kl.iterator();
    while (it.next()) |k| {
        if (!std.mem.endsWith(u8, k, ".module")) continue;
        const unit_name = k["svc.".len .. k.len - ".module".len];
        if (unit_name.len == 0 or std.mem.indexOfScalar(u8, unit_name, '.') != null) continue;
        if (!found_any) {
            g_con.write("UNIT             ENABLED  KIND     RESTART     MODULE\n") catch {};
            found_any = true;
        }
        var kbuf: [128]u8 = undefined;
        var mod_buf: [upi.max_module_len]u8 = undefined;
        var kind_buf: [32]u8 = undefined;
        var rst_buf: [32]u8 = undefined;
        var en_buf: [16]u8 = undefined;

        const mod_str = (cfg.get(k, &mod_buf) catch null) orelse "?";
        const k_kind = std.fmt.bufPrint(&kbuf, "svc.{s}.kind", .{unit_name}) catch continue;
        const kind_str = (cfg.get(k_kind, &kind_buf) catch null) orelse "daemon";
        const k_rst = std.fmt.bufPrint(&kbuf, "svc.{s}.restart", .{unit_name}) catch continue;
        const rst_str = (cfg.get(k_rst, &rst_buf) catch null) orelse "on-failure";
        const k_en = std.fmt.bufPrint(&kbuf, "svc.{s}.enabled", .{unit_name}) catch continue;
        const en_str = (cfg.get(k_en, &en_buf) catch null) orelse "false";

        g_con.printFmt("{s:<16} {s:<8} {s:<8} {s:<11} {s}\n", .{
            unit_name, en_str, kind_str, rst_str, mod_str,
        });
    }
    if (!found_any) {
        g_con.write("(no defined units; use 'svc define <name> <module> ...')\n") catch {};
    }
}

fn svcSetEnabled(args: [][]const u8, enabled: bool) void {
    const cfg = g_uci orelse {
        g_con.write("error: no UCI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.printFmt("usage: svc {s} <unit_name>\n", .{if (enabled) "enable" else "disable"});
        return;
    }
    const name = args[0];
    var kbuf: [128]u8 = undefined;
    var tmp: [upi.max_module_len]u8 = undefined;
    const k_mod = std.fmt.bufPrint(&kbuf, "svc.{s}.module", .{name}) catch return;
    if ((cfg.get(k_mod, &tmp) catch null) == null) {
        g_con.printFmt("svc: unit '{s}' is not defined\n", .{name});
        return;
    }
    const k_en = std.fmt.bufPrint(&kbuf, "svc.{s}.enabled", .{name}) catch return;
    cfg.set(k_en, if (enabled) "true" else "false") catch |err| {
        g_con.printFmt("svc error: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.printFmt("unit '{s}' {s}\n", .{ name, if (enabled) "enabled" else "disabled" });
}

fn svcUndefine(args: [][]const u8) void {
    const cfg = g_uci orelse {
        g_con.write("error: no UCI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: svc undefine <unit_name>\n") catch {};
        return;
    }
    const name = args[0];
    var kbuf: [128]u8 = undefined;
    var removed_any = false;
    const fields = [_][]const u8{ "module", "kind", "restart", "grants", "enabled" };
    for (fields) |field| {
        const k = std.fmt.bufPrint(&kbuf, "svc.{s}.{s}", .{ name, field }) catch continue;
        if (cfg.delete(k) catch false) removed_any = true;
    }
    if (removed_any) {
        g_con.printFmt("undefined unit '{s}'\n", .{name});
    } else {
        g_con.printFmt("svc undefine: unit '{s}' not found\n", .{name});
    }
}

fn cmdLs(args: [][]const u8) void {
    const fs = g_ufsi orelse {
        g_con.write("error: no UFSI capability\n") catch {};
        return;
    };
    const prefix = if (args.len >= 1) args[0] else "";
    var buf: [4096]u8 = undefined;
    const dl = fs.list(prefix, &buf) catch |err| {
        g_con.printFmt("ls error: {s}\n", .{@errorName(err)});
        return;
    };
    if (dl.count == 0) {
        g_con.write("(empty)\n") catch {};
        return;
    }
    var it = dl.iterator();
    while (it.next()) |ent| {
        g_con.printFmt("{s:<8} {d:>8}  {s}\n", .{ @tagName(ent.kind), ent.size, ent.path });
    }
}

fn cmdStat(args: [][]const u8) void {
    const fs = g_ufsi orelse {
        g_con.write("error: no UFSI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: stat <path>\n") catch {};
        return;
    }
    const st = fs.stat(args[0]) catch |err| {
        g_con.printFmt("stat error: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.printFmt("{s}: exists={} kind={s} size={d}\n", .{ args[0], st.exists, @tagName(st.kind), st.size });
}

fn cmdCat(args: [][]const u8) void {
    const fs = g_ufsi orelse {
        g_con.write("error: no UFSI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: cat <path>\n") catch {};
        return;
    }
    const fh = fs.open(args[0], .read, .{}) catch |err| {
        g_con.printFmt("cat error: {s}\n", .{@errorName(err)});
        return;
    };
    defer fs.close(fh) catch {};
    var buf: [2048]u8 = undefined;
    var off: u64 = 0;
    var last_byte: u8 = '\n';
    while (true) {
        const r = fs.readChunk(fh, off, &buf) catch |err| {
            g_con.printFmt("read error: {s}\n", .{@errorName(err)});
            return;
        };
        if (r.len == 0) break;
        g_con.write(buf[0..r.len]) catch {};
        last_byte = buf[r.len - 1];
        off += r.len;
        if (r.eof) break;
    }
    if (off > 0 and last_byte != '\n') {
        g_con.write("\n") catch {};
    }
}

fn cmdTouch(args: [][]const u8) void {
    const fs = g_ufsi orelse {
        g_con.write("error: no UFSI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: touch <path>\n") catch {};
        return;
    }
    const fh = fs.open(args[0], .read_write, .{ .create = true }) catch |err| {
        g_con.printFmt("touch error: {s}\n", .{@errorName(err)});
        return;
    };
    fs.close(fh) catch {};
    g_con.printFmt("touched {s}\n", .{args[0]});
}

fn cmdWrite(line: []const u8, args: [][]const u8) void {
    const fs = g_ufsi orelse {
        g_con.write("error: no UFSI capability\n") catch {};
        return;
    };
    if (args.len < 2) {
        g_con.write("usage: write <path> <text...>\n") catch {};
        return;
    }
    const text = restAfterToken(line, args[0]);
    const fh = fs.open(args[0], .read_write, .{ .create = true, .truncate = true }) catch |err| {
        g_con.printFmt("write error: {s}\n", .{@errorName(err)});
        return;
    };
    defer fs.close(fh) catch {};
    const n = fs.writeChunk(fh, 0, text) catch |err| {
        g_con.printFmt("write error: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.printFmt("wrote {d} bytes to {s}\n", .{ n, args[0] });
}

fn cmdCp(args: [][]const u8) void {
    const fs = g_ufsi orelse {
        g_con.write("error: no UFSI capability\n") catch {};
        return;
    };
    if (args.len < 2) {
        g_con.write("usage: cp <src> <dst>\n") catch {};
        return;
    }
    const src_h = fs.open(args[0], .read, .{}) catch |err| {
        g_con.printFmt("cp error: {s}\n", .{@errorName(err)});
        return;
    };
    defer fs.close(src_h) catch {};
    const dst_h = fs.open(args[1], .read_write, .{ .create = true, .truncate = true }) catch |err| {
        g_con.printFmt("cp error: {s}\n", .{@errorName(err)});
        return;
    };
    defer fs.close(dst_h) catch {};

    var buf: [2048]u8 = undefined;
    var off: u64 = 0;
    while (true) {
        const r = fs.readChunk(src_h, off, &buf) catch |err| {
            g_con.printFmt("cp read error: {s}\n", .{@errorName(err)});
            return;
        };
        if (r.len == 0) break;
        _ = fs.writeChunk(dst_h, off, buf[0..r.len]) catch |err| {
            g_con.printFmt("cp write error: {s}\n", .{@errorName(err)});
            return;
        };
        off += r.len;
        if (r.eof) break;
    }
    g_con.printFmt("copied {d} bytes {s} -> {s}\n", .{ off, args[0], args[1] });
}

fn cmdMv(args: [][]const u8) void {
    const fs = g_ufsi orelse {
        g_con.write("error: no UFSI capability\n") catch {};
        return;
    };
    if (args.len < 2) {
        g_con.write("usage: mv <src> <dst>\n") catch {};
        return;
    }
    fs.rename(args[0], args[1]) catch |err| {
        g_con.printFmt("mv error: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.printFmt("moved {s} -> {s}\n", .{ args[0], args[1] });
}

fn cmdRm(args: [][]const u8) void {
    const fs = g_ufsi orelse {
        g_con.write("error: no UFSI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: rm <path>\n") catch {};
        return;
    }
    fs.remove(args[0]) catch |err| {
        g_con.printFmt("rm error: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.printFmt("removed {s}\n", .{args[0]});
}

fn cmdCfg(line: []const u8, args: [][]const u8) void {
    const cfg = g_uci orelse {
        g_con.write("error: no UCI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: cfg get <k> | cfg set <k> <v...> | cfg del <k> | cfg list [prefix]\n") catch {};
        return;
    }
    const sub = args[0];
    if (std.mem.eql(u8, sub, "get") and args.len >= 2) {
        var vbuf: [1024]u8 = undefined;
        const val = cfg.get(args[1], &vbuf) catch |err| {
            g_con.printFmt("cfg get error: {s}\n", .{@errorName(err)});
            return;
        };
        if (val) |v| {
            g_con.printFmt("{s} = {s}\n", .{ args[1], v });
        } else {
            g_con.printFmt("{s}: (not found)\n", .{args[1]});
        }
    } else if (std.mem.eql(u8, sub, "set") and args.len >= 3) {
        const val = restAfterToken(line, args[1]);
        cfg.set(args[1], val) catch |err| {
            g_con.printFmt("cfg set error: {s}\n", .{@errorName(err)});
            return;
        };
        g_con.printFmt("ok: {s} = {s}\n", .{ args[1], val });
    } else if (std.mem.eql(u8, sub, "del") and args.len >= 2) {
        const existed = cfg.delete(args[1]) catch |err| {
            g_con.printFmt("cfg del error: {s}\n", .{@errorName(err)});
            return;
        };
        g_con.printFmt("deleted={}\n", .{existed});
    } else if (std.mem.eql(u8, sub, "list")) {
        const prefix = if (args.len >= 2) args[1] else "";
        var lbuf: [2048]u8 = undefined;
        const kl = cfg.list(prefix, &lbuf) catch |err| {
            g_con.printFmt("cfg list error: {s}\n", .{@errorName(err)});
            return;
        };
        var it = kl.iterator();
        while (it.next()) |k| {
            g_con.printFmt("  {s}\n", .{k});
        }
    } else {
        g_con.write("usage: cfg get <k> | cfg set <k> <v...> | cfg del <k> | cfg list [prefix]\n") catch {};
    }
}
