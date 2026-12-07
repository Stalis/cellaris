//! Sandboxed Cellaris WebAssembly HTTP/1.1 Web Server (`wasm32-freestanding`).
//!
//! Combines all four Cellaris system interfaces in a single isolated guest binary:
//!   * UCI v1  — reads scoped config (`<scope>host`, `<scope>port`, `<scope>title`, `<scope>max_requests`)
//!   * UFSI v1 — serves static files (`/index.html`, `/<file>`) from RAMFS
//!   * UNI v1  — listens on TCP and accepts/reads/writes HTTP/1.1 streams
//!   * UTI v1  — spawns a Go-style goroutine per HTTP connection (`go handleConn(conn)`)
const std = @import("std");
const cellaris = @import("cellaris_guest");
const uni = cellaris.uni;
const uti = cellaris.uti;

var g_uni: cellaris.UniClient = undefined;
var g_uti: cellaris.UtiClient = undefined;
var g_ufsi: ?cellaris.UfsiClient = null;

var g_title_buf: [128]u8 = undefined;
var g_title_len: usize = 0;
var g_scope_buf: [64]u8 = undefined;
var g_scope_len: usize = 0;
var g_req_counter: u32 = 0;
var g_done_ch: uti.ChanHandle = .invalid;

export fn _start() callconv(.c) i32 {
    run() catch |err| {
        cellaris.logFmt("http-server error: {s}", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn titleSlice() []const u8 {
    return g_title_buf[0..g_title_len];
}

fn scopeSlice() []const u8 {
    return g_scope_buf[0..g_scope_len];
}

fn setTitle(s: []const u8) void {
    const n = @min(s.len, g_title_buf.len);
    @memcpy(g_title_buf[0..n], s[0..n]);
    g_title_len = n;
}

fn setScope(s: []const u8) void {
    const n = @min(s.len, g_scope_buf.len);
    @memcpy(g_scope_buf[0..n], s[0..n]);
    g_scope_len = n;
}

fn parseHttpPath(req: []const u8) ?[]const u8 {
    // Expect: "GET /path HTTP/1.1\r\n..."
    const line_end = std.mem.indexOf(u8, req, "\r\n") orelse std.mem.indexOfScalar(u8, req, '\n') orelse req.len;
    const first_line = req[0..line_end];
    const sp1 = std.mem.indexOfScalar(u8, first_line, ' ') orelse return null;
    const method = first_line[0..sp1];
    if (!std.mem.eql(u8, method, "GET")) return null;
    const rest = first_line[sp1 + 1 ..];
    const sp2 = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
    const raw_path = rest[0..sp2];
    if (raw_path.len == 0 or raw_path[0] != '/') return null;
    // Strip query string if present
    if (std.mem.indexOfScalar(u8, raw_path, '?')) |q| return raw_path[0..q];
    return raw_path;
}

fn contentTypeFor(path: []const u8) []const u8 {
    if (std.mem.endsWith(u8, path, ".html")) return "text/html; charset=utf-8";
    if (std.mem.endsWith(u8, path, ".json")) return "application/json";
    if (std.mem.endsWith(u8, path, ".css")) return "text/css; charset=utf-8";
    if (std.mem.endsWith(u8, path, ".js")) return "application/javascript";
    return "text/plain; charset=utf-8";
}

fn sendResponse(conn: uni.NetHandle, status: []const u8, content_type: []const u8, body: []const u8) void {
    var hdr_buf: [512]u8 = undefined;
    const hdr = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\nX-Powered-By: Cellaris-Wasm\r\n\r\n",
        .{ status, content_type, body.len },
    ) catch return;
    _ = g_uni.send(conn, hdr) catch return;
    if (body.len > 0) {
        _ = g_uni.send(conn, body) catch return;
    }
}

fn handleConn(conn_raw: u64) callconv(.c) i64 {
    const conn: uni.NetHandle = @enumFromInt(conn_raw);
    defer {
        g_uni.close(conn) catch {};
        if (g_done_ch != .invalid) {
            g_uti.chanSend(g_done_ch, "1") catch {};
        }
    }

    const gid = g_uti.selfId() catch 0;
    g_req_counter += 1;
    const req_num = g_req_counter;

    var req_buf: [2048]u8 = undefined;
    const r = g_uni.recv(conn, &req_buf) catch return -1;
    if (r.data.len == 0) return 0;

    const path = parseHttpPath(r.data) orelse {
        sendResponse(conn, "400 Bad Request", "text/plain", "Bad Request\n");
        return 0;
    };

    cellaris.logFmt("[g={d} req=#{d}] GET {s}", .{ gid, req_num, path });

    if (std.mem.eql(u8, path, "/health")) {
        sendResponse(conn, "200 OK", "text/plain", "ok\n");
        return 0;
    }

    if (std.mem.eql(u8, path, "/api/info")) {
        var json_buf: [512]u8 = undefined;
        const json = std.fmt.bufPrint(
            &json_buf,
            "{{\"server\":\"{s}\",\"scope\":\"{s}\",\"requests\":{d},\"goroutine\":{d}}}\n",
            .{ titleSlice(), scopeSlice(), req_num, gid },
        ) catch return -2;
        sendResponse(conn, "200 OK", "application/json", json);
        return 0;
    }

    // Serve static files from UFSI (map "/" -> "/index.html")
    const fs_path = if (std.mem.eql(u8, path, "/")) "/index.html" else path;
    if (g_ufsi) |fs| {
        if (fs.open(fs_path, .read, .{})) |fh| {
            defer fs.close(fh) catch {};
            var file_buf: [2048]u8 = undefined;
            const rd = fs.readChunk(fh, 0, &file_buf) catch {
                sendResponse(conn, "500 Internal Server Error", "text/plain", "Read failed\n");
                return 0;
            };
            sendResponse(conn, "200 OK", contentTypeFor(fs_path), file_buf[0..rd.len]);
            return 0;
        } else |_| {}
    }

    sendResponse(conn, "404 Not Found", "text/plain", "Not Found\n");
    return 0;
}

fn run() !void {
    g_uni = cellaris.UniClient.discover() orelse {
        cellaris.logStr("No UNI v1 capability granted!");
        return error.AbiFailed;
    };
    g_uti = cellaris.UtiClient.discover() orelse {
        cellaris.logStr("No UTI v1 capability granted!");
        return error.AbiFailed;
    };
    g_ufsi = cellaris.UfsiClient.discover();

    var host_buf: [64]u8 = undefined;
    var host_len: usize = 9;
    @memcpy(host_buf[0..9], "127.0.0.1");
    var port: u16 = 8080;
    var max_requests: u32 = 0; // 0 = serve forever
    setTitle("Cellaris Sandboxed Wasm HTTP Server");
    setScope("default.");

    // Load scoped config from UCI v1 if granted
    if (cellaris.UciClient.discover()) |cfg| {
        if (cfg.whoami()) |me| {
            setScope(me.scope());
            var kbuf: [128]u8 = undefined;
            var vbuf: [128]u8 = undefined;

            if (std.fmt.bufPrint(&kbuf, "{s}host", .{me.scope()})) |k| {
                if (cfg.get(k, &vbuf) catch null) |v| {
                    const n = @min(v.len, host_buf.len);
                    @memcpy(host_buf[0..n], v[0..n]);
                    host_len = n;
                }
            } else |_| {}

            if (std.fmt.bufPrint(&kbuf, "{s}port", .{me.scope()})) |k| {
                if (cfg.get(k, &vbuf) catch null) |v| {
                    port = std.fmt.parseInt(u16, v, 10) catch port;
                }
            } else |_| {}

            if (std.fmt.bufPrint(&kbuf, "{s}title", .{me.scope()})) |k| {
                if (cfg.get(k, &vbuf) catch null) |v| {
                    setTitle(v);
                }
            } else |_| {}

            if (std.fmt.bufPrint(&kbuf, "{s}max_requests", .{me.scope()})) |k| {
                if (cfg.get(k, &vbuf) catch null) |v| {
                    max_requests = std.fmt.parseInt(u32, v, 10) catch 0;
                }
            } else |_| {}
        } else |_| {}
    }

    // Seed a default /index.html in UFSI if missing
    if (g_ufsi) |fs| {
        const st = fs.stat("/index.html") catch null;
        if (st == null or !st.?.exists) {
            if (fs.open("/index.html", .read_write, .{ .create = true })) |fh| {
                defer fs.close(fh) catch {};
                var html_buf: [512]u8 = undefined;
                if (std.fmt.bufPrint(
                    &html_buf,
                    "<!doctype html><html><body><h1>{s}</h1><p>Served from sandboxed Wasm via Cellaris (UNI + UFSI + UCI + UTI goroutines).</p></body></html>\n",
                    .{titleSlice()},
                )) |html| {
                    _ = fs.writeChunk(fh, 0, html) catch {};
                } else |_| {}
            } else |_| {}
        }
    }

    const host = host_buf[0..host_len];
    const listen_res = try g_uni.listen(host, port);
    defer g_uni.close(listen_res.listener) catch {};

    cellaris.logFmt("HTTP listening on http://{s}:{d}/ (title=\"{s}\")", .{ host, listen_res.bound_port, titleSlice() });

    if (max_requests > 0) {
        g_done_ch = try g_uti.chanCreate(max_requests);
    }

    var accepted: u32 = 0;
    var peer_buf: [64]u8 = undefined;
    while (max_requests == 0 or accepted < max_requests) {
        const acc = try g_uni.accept(listen_res.listener, &peer_buf);
        accepted += 1;
        _ = try g_uti.spawn(&handleConn, @intFromEnum(acc.conn));
    }

    // Wait for all spawned connection goroutines to finish before shutting down
    if (max_requests > 0) {
        var done: u32 = 0;
        var tmp: [8]u8 = undefined;
        while (done < max_requests) : (done += 1) {
            _ = try g_uti.chanRecv(g_done_ch, &tmp);
        }
        cellaris.logFmt("HTTP server cleanly served {d} requests and exited.", .{max_requests});
    }
}
