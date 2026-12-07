//! Cellaris Sandboxed File Storage Service (`file-server.wasm`).
//!
//! Demonstrates declarative manifest-driven multi-port wiring & Wasm-to-Wasm IPC:
//!   * `[[provides]] port = "output"` (`ufsi/v1`, read-only) — serves UFSI requests
//!     arriving from other Cellaris services via `USVC v1`.
//!   * `[[depends.required]] port = "default"` (`ufsi/v1`) — backing storage filesystem.
//!   * `[[depends.required]] port = "logs"` (`ufsi/v1`) — separate audit log filesystem.
//!   * `[[depends.optional]] port = "web-api"` (`uni/v1`) — optional network port.
//!   * Automatic `port = "config"` (`uci/v1`) — reads optional `<service>.log_file`.
const std = @import("std");
const cellaris = @import("cellaris_guest");
const ufsi = cellaris.ufsi;
const wire = cellaris.wire;

var g_backing: cellaris.UfsiClient = undefined;
var g_logs: cellaris.UfsiClient = undefined;
var g_srv: cellaris.UsvcServer = undefined;

var g_log_path_buf: [64]u8 = undefined;
var g_log_path_len: usize = 0;

fn logPath() []const u8 {
    return g_log_path_buf[0..g_log_path_len];
}

fn appendAudit(entry: []const u8) void {
    const path = logPath();
    const st = g_logs.stat(path) catch return;
    const h = g_logs.open(path, .write, .{ .create = true }) catch return;
    defer g_logs.close(h) catch {};
    const off: u64 = if (st.exists) st.size else 0;
    _ = g_logs.writeChunk(h, off, entry) catch {};
}

fn appendAuditFmt(comptime fmt: []const u8, args: anytype) void {
    var buf: [256]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
    appendAudit(s);
}

fn mapGuestErrToWire(err: cellaris.GuestError) wire.ErrorCode {
    return switch (err) {
        error.NotFound => .not_found,
        error.PermissionDenied => .permission_denied,
        error.InvalidHandle => .invalid_handle,
        error.InvalidOffset => .invalid_offset,
        error.ResourceExhausted => .resource_exhausted,
        error.Unauthenticated => .unauthenticated,
        else => .internal_error,
    };
}

export fn _start() callconv(.c) i32 {
    g_backing = cellaris.UfsiClient.discoverPort("default") orelse {
        cellaris.logStr("file-server: missing required UFSI port 'default'");
        return 1;
    };
    g_logs = cellaris.UfsiClient.discoverPort("logs") orelse {
        cellaris.logStr("file-server: missing required UFSI port 'logs'");
        return 2;
    };
    g_srv = cellaris.UsvcServer.discoverPort("output") orelse {
        cellaris.logStr("file-server: missing provided USVC port 'output'");
        return 3;
    };

    const def_log = "/audit.log";
    @memcpy(g_log_path_buf[0..def_log.len], def_log);
    g_log_path_len = def_log.len;

    // Optional service configuration via UCI (`<service>.log_file`)
    if (cellaris.UciClient.discoverPort("config")) |cfg| {
        if (cfg.whoami()) |me| {
            var kbuf: [128]u8 = undefined;
            if (std.fmt.bufPrint(&kbuf, "{s}log_file", .{me.scope()})) |k| {
                var vbuf: [64]u8 = undefined;
                if (cfg.get(k, &vbuf) catch null) |v| {
                    if (v.len > 0 and v.len <= g_log_path_buf.len and v[0] == '/') {
                        @memcpy(g_log_path_buf[0..v.len], v);
                        g_log_path_len = v.len;
                    }
                }
            } else |_| {}
        } else |_| {}
    }

    const has_web = cellaris.UniClient.discoverPort("web-api") != null;
    cellaris.logFmt("file-server ready (output=ufsi/v1, log_file={s}, web-api={})", .{ logPath(), has_web });
    appendAudit("START file-server\n");

    var recv_buf: [4096]u8 = undefined;
    var resp_buf: [4096]u8 = undefined;
    var io_buf: [2048]u8 = undefined;

    while (true) {
        const inc = g_srv.recv(&recv_buf) catch |err| {
            cellaris.logFmt("file-server recv stopped: {s}", .{@errorName(err)});
            break;
        };

        const req = ufsi.decodeRequest(inc.opcode, inc.payload) catch |err| {
            g_srv.replyErr(inc.req_id, ufsi.errorCode(err)) catch break;
            continue;
        };

        switch (req) {
            .stat => |r| {
                if (!inc.rights.list and !inc.rights.read and !inc.rights.admin) {
                    g_srv.replyErr(inc.req_id, .permission_denied) catch break;
                    continue;
                }
                appendAuditFmt("STAT {s}\n", .{r.path});
                const st = g_backing.stat(r.path) catch |err| {
                    g_srv.replyErr(inc.req_id, mapGuestErrToWire(err)) catch break;
                    continue;
                };
                const enc = ufsi.encodeResult(.{ .stat = st }, &resp_buf) catch {
                    g_srv.replyErr(inc.req_id, .internal_error) catch break;
                    continue;
                };
                g_srv.replyOk(inc.req_id, enc) catch break;
            },
            .list => |r| {
                if (!inc.rights.list and !inc.rights.admin) {
                    g_srv.replyErr(inc.req_id, .permission_denied) catch break;
                    continue;
                }
                appendAuditFmt("LIST {s}\n", .{r.prefix});
                // Forward LIST payload directly to backing UFSI
                const op_id = cellaris.submitRaw(g_backing.cap_id, inc.opcode, inc.payload) catch {
                    g_srv.replyErr(inc.req_id, .internal_error) catch break;
                    continue;
                };
                const w = cellaris.waitRaw(g_backing.cap_id, op_id, -1, &resp_buf) catch {
                    g_srv.replyErr(inc.req_id, .internal_error) catch break;
                    continue;
                };
                if (w.meta.kind == 0) {
                    g_srv.replyOk(inc.req_id, w.payload) catch break;
                } else {
                    g_srv.replyErr(inc.req_id, @enumFromInt(@as(u16, @truncate(w.meta.value)))) catch break;
                }
            },
            .open => |r| {
                // `file-server` provides read-only UFSI (`output`)
                if (r.mode.canWrite() or r.flags.create or r.flags.truncate) {
                    appendAuditFmt("DENY OPEN(write) {s}\n", .{r.path});
                    g_srv.replyErr(inc.req_id, .permission_denied) catch break;
                    continue;
                }
                if (!inc.rights.read and !inc.rights.admin) {
                    g_srv.replyErr(inc.req_id, .permission_denied) catch break;
                    continue;
                }
                appendAuditFmt("OPEN {s}\n", .{r.path});
                const h = g_backing.open(r.path, .read, .{}) catch |err| {
                    g_srv.replyErr(inc.req_id, mapGuestErrToWire(err)) catch break;
                    continue;
                };
                const enc = ufsi.encodeResult(.{ .open = h }, &resp_buf) catch {
                    g_srv.replyErr(inc.req_id, .internal_error) catch break;
                    continue;
                };
                g_srv.replyOk(inc.req_id, enc) catch break;
            },
            .read => |r| {
                if (!inc.rights.read and !inc.rights.admin) {
                    g_srv.replyErr(inc.req_id, .permission_denied) catch break;
                    continue;
                }
                const want = @min(r.length, @as(u32, io_buf.len));
                const rr = g_backing.readChunk(r.handle, r.offset, io_buf[0..want]) catch |err| {
                    g_srv.replyErr(inc.req_id, mapGuestErrToWire(err)) catch break;
                    continue;
                };
                const enc = ufsi.encodeResult(.{ .read = .{ .eof = rr.eof, .data = io_buf[0..rr.len] } }, &resp_buf) catch {
                    g_srv.replyErr(inc.req_id, .internal_error) catch break;
                    continue;
                };
                g_srv.replyOk(inc.req_id, enc) catch break;
            },
            .close => |r| {
                g_backing.close(r.handle) catch |err| {
                    g_srv.replyErr(inc.req_id, mapGuestErrToWire(err)) catch break;
                    continue;
                };
                g_srv.replyOk(inc.req_id, &.{}) catch break;
            },
            .write, .remove, .rename => {
                appendAudit("DENY WRITE/MUTATE\n");
                g_srv.replyErr(inc.req_id, .permission_denied) catch break;
            },
        }
    }
    return 0;
}
