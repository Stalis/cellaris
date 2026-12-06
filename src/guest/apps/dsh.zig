//! DSOS Service Shell (`dsh.wasm`) — Sandboxed WebAssembly Shell via UConI v1.
//!
//! Runs as a normal kernel-managed Wasm service with zero POSIX/WASI access.
//! Interacts strictly via granted DSOS capabilities:
//!   * UConI v1 — interactive console input/output
//!   * UPI v1   — spawn/list/wait/stop/logs for all kernel & Wasm services
//!   * UFSI v1  — file inspection/reading/writing
//!   * UCI v1   — key-value configuration management
const std = @import("std");
const dsos = @import("dsos_guest");
const wire = dsos.wire;
const auth = dsos.auth;
const upi = dsos.upi;

var g_con: dsos.UConIClient = undefined;
var g_upi: ?dsos.UpiClient = null;
var g_ufsi: ?dsos.UfsiClient = null;
var g_uci: ?dsos.UciClient = null;

export fn _start() callconv(.c) i32 {
    g_con = dsos.UConIClient.discover() orelse {
        dsos.logStr("dsh: no UConI v1 capability granted!");
        return 1;
    };
    g_upi = dsos.UpiClient.discover();
    g_ufsi = dsos.UfsiClient.discover();
    g_uci = dsos.UciClient.discover();

    g_con.write("DSOS Service Shell (dsh.wasm) — type 'help' for commands.\n") catch return 1;

    var line_buf: [1024]u8 = undefined;
    while (true) {
        g_con.write("dsh> ") catch break;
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
    } else if (std.mem.eql(u8, cmd, "ps")) {
        cmdPs();
    } else if (std.mem.eql(u8, cmd, "run")) {
        cmdRun(args[1..]);
    } else if (std.mem.eql(u8, cmd, "logs")) {
        cmdLogs(args[1..]);
    } else if (std.mem.eql(u8, cmd, "stop") or std.mem.eql(u8, cmd, "kill")) {
        cmdStop(args[1..]);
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
        \\  caps                                    List granted DSOS capabilities
        \\  ps                                      List kernel & Wasm services (UPI.LIST)
        \\  run <mod> [--as <name>] [--daemon]      Spawn Wasm service with explicit grants
        \\      [--grant <spec>...] [&]             Specs: ufsi[:ro|rw], uci:<scope>[:ro|rw], uni:<scope>, upi[:ro|rw]
        \\  logs <sid>                              Show captured logs of service <sid>
        \\  stop|kill <sid>                         Stop a running daemon service (UPI.STOP)
        \\  ls [prefix]                             List files in UFSI (UFSI.LIST)
        \\  cat <path>                              Print file contents from UFSI
        \\  stat <path>                             Stat file in UFSI
        \\  touch <path>                            Create empty file if missing
        \\  write <path> <text...>                  Write text to file in UFSI
        \\  cp <src> <dst>                          Copy file inside UFSI
        \\  mv <src> <dst>                          Rename file (UFSI.RENAME)
        \\  rm <path>                               Remove file (UFSI.REMOVE)
        \\  cfg get|set|del|list ...                Manage UCI key-value config
        \\  exit|quit                               Exit dsh
        \\
    ) catch {};
}

fn cmdCaps() void {
    const count = dsos.abi.cap_count();
    g_con.printFmt("Granted capabilities ({d}):\n", .{count});
    var id: i32 = 1;
    while (id <= count) : (id += 1) {
        if (dsos.getCapInfo(id)) |info| {
            g_con.printFmt("  cap {d}: {s}/v{d}\n", .{ id, ifaceName(info.interface), info.version });
        }
    }
}

fn cmdPs() void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    var buf: [4096]u8 = undefined;
    const list = proc.list(&buf) catch |err| {
        g_con.printFmt("ps error: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.write("ID   KIND     STATE     EXIT  G    NAME             MODULE\n") catch {};
    var it = list.iterator();
    while (it.next()) |s| {
        g_con.printFmt("{d:<4} {s:<8} {s:<9} {d:<5} {d:<4} {s:<16} {s}\n", .{
            s.id,
            @tagName(s.kind),
            @tagName(s.state),
            s.exit_code,
            s.goroutines,
            s.name,
            s.module_path,
        });
    }
}

fn parseRightsTag(tag: []const u8) auth.Rights {
    if (std.mem.eql(u8, tag, "ro")) return auth.Rights.read_only;
    if (std.mem.eql(u8, tag, "all")) return auth.Rights.all;
    return auth.Rights.read_write;
}

fn parseGrantSpec(spec: []const u8) ?upi.CapGrant {
    if (std.mem.eql(u8, spec, "ufsi")) return .{ .interface = .ufsi, .rights = auth.Rights.read_write, .scope = "*" };
    if (std.mem.startsWith(u8, spec, "ufsi:")) {
        return .{ .interface = .ufsi, .rights = parseRightsTag(spec["ufsi:".len..]), .scope = "*" };
    }
    if (std.mem.eql(u8, spec, "upi")) return .{ .interface = .upi, .rights = auth.Rights.all, .scope = "*" };
    if (std.mem.startsWith(u8, spec, "upi:")) {
        return .{ .interface = .upi, .rights = parseRightsTag(spec["upi:".len..]), .scope = "*" };
    }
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

fn cmdRun(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len == 0) {
        g_con.write("usage: run <module_path> [--as <name>] [--daemon] [--grant <spec>...] [&]\n") catch {};
        return;
    }

    const mod_path = args[0];
    var name: []const u8 = defaultNameFromModule(mod_path);
    var kind: upi.ServiceKind = .oneshot;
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

    const sid = proc.spawn(.{
        .kind = kind,
        .restart_policy = if (kind == .daemon) .on_failure else .never,
        .fuel = 0,
        .name = name,
        .module_path = mod_path,
        .grants = grants_buf[0..grant_count],
    }) catch |err| {
        g_con.printFmt("spawn failed: {s}\n", .{@errorName(err)});
        return;
    };

    if (background) {
        g_con.printFmt("[started sid={d} name={s} kind={s}]\n", .{ sid, name, @tagName(kind) });
        return;
    }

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

fn cmdLogs(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: logs <sid>\n") catch {};
        return;
    }
    const sid = std.fmt.parseInt(u64, args[0], 10) catch {
        g_con.write("error: invalid service id\n") catch {};
        return;
    };
    var lbuf: [4096]u8 = undefined;
    const lg = proc.logs(sid, 0, &lbuf) catch |err| {
        g_con.printFmt("logs error: {s}\n", .{@errorName(err)});
        return;
    };
    if (lg.data.len == 0) {
        g_con.write("(no logs)\n") catch {};
    } else {
        g_con.write(lg.data) catch {};
    }
}

fn cmdStop(args: [][]const u8) void {
    const proc = g_upi orelse {
        g_con.write("error: no UPI capability\n") catch {};
        return;
    };
    if (args.len < 1) {
        g_con.write("usage: stop <sid>\n") catch {};
        return;
    }
    const sid = std.fmt.parseInt(u64, args[0], 10) catch {
        g_con.write("error: invalid service id\n") catch {};
        return;
    };
    proc.stop(sid) catch |err| {
        g_con.printFmt("stop error: {s}\n", .{@errorName(err)});
        return;
    };
    g_con.printFmt("stop requested for sid={d}\n", .{sid});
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
