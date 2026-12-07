//! Sandboxed Cellaris WebAssembly guest exercising UCI v1 + scope isolation.
//!
//! Demonstrates:
//!   1. Discovering its granted UCI v1 capability and querying WHOAMI.
//!   2. Reading, writing, listing, and deleting keys inside its own scope.
//!   3. Proving cross-app isolation: every attempt to read, write, delete, or
//!      list another app's keys (`app_beta.*` or global `""`) is denied with
//!      `PermissionDenied`.
const std = @import("std");
const cellaris = @import("cellaris_guest");

export fn _start() callconv(.c) i32 {
    run() catch |err| {
        cellaris.logFmt("uci guest error: {s}", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn makeKey(buf: []u8, scope: []const u8, name: []const u8) ![]const u8 {
    return std.fmt.bufPrint(buf, "{s}{s}", .{ scope, name }) catch return error.ProtocolError;
}

fn run() !void {
    cellaris.logStr("UCI Wasm guest starting...");

    const cfg = cellaris.UciClient.discover() orelse {
        cellaris.logStr("No UCI v1 capability granted!");
        return error.AbiFailed;
    };

    const me = try cfg.whoami();
    cellaris.logFmt("1. WHOAMI -> subject={s} scope={s}", .{ me.subject(), me.scope() });

    var k1_buf: [128]u8 = undefined;
    var k2_buf: [128]u8 = undefined;
    var k3_buf: [128]u8 = undefined;
    const k_theme = try makeKey(&k1_buf, me.scope(), "ui.theme");
    const k_lang = try makeKey(&k2_buf, me.scope(), "ui.lang");
    const k_temp = try makeKey(&k3_buf, me.scope(), "temp_flag");

    // 2. Write keys inside own authorized scope
    try cfg.set(k_theme, "dark");
    try cfg.set(k_lang, "ru");
    try cfg.set(k_temp, "1");
    cellaris.logFmt("2. SET 3 keys inside scope {s}: OK", .{me.scope()});

    // 3. Read back and verify
    var val_buf: [256]u8 = undefined;
    const theme = (try cfg.get(k_theme, &val_buf)) orelse return error.ProtocolError;
    if (!std.mem.eql(u8, theme, "dark")) return error.ProtocolError;
    cellaris.logFmt("3. GET {s} -> \"{s}\"", .{ k_theme, theme });

    // 4. List own scope
    var list_buf: [2048]u8 = undefined;
    const list1 = try cfg.list(me.scope(), &list_buf);
    if (list1.count != 3) return error.ProtocolError;
    cellaris.logFmt("4. LIST {s} -> {d} keys", .{ me.scope(), list1.count });

    // 5. Delete temp key and verify count drops to 2
    const existed = try cfg.delete(k_temp);
    if (!existed) return error.ProtocolError;
    const list2 = try cfg.list(me.scope(), &list_buf);
    if (list2.count != 2) return error.ProtocolError;
    cellaris.logFmt("5. DELETE {s} -> remaining={d}", .{ k_temp, list2.count });

    // 6. Attempt cross-app access against app_beta.* — MUST ALL BE DENIED!
    if (cfg.get("app_beta.secret", &val_buf)) |_| {
        return error.ProtocolError;
    } else |err| {
        if (err != error.PermissionDenied) return err;
    }

    if (cfg.set("app_beta.hijack", "pwned")) |_| {
        return error.ProtocolError;
    } else |err| {
        if (err != error.PermissionDenied) return err;
    }

    if (cfg.delete("app_beta.secret")) |_| {
        return error.ProtocolError;
    } else |err| {
        if (err != error.PermissionDenied) return err;
    }

    if (cfg.list("app_beta.", &list_buf)) |_| {
        return error.ProtocolError;
    } else |err| {
        if (err != error.PermissionDenied) return err;
    }

    if (cfg.list("", &list_buf)) |_| {
        return error.ProtocolError;
    } else |err| {
        if (err != error.PermissionDenied) return err;
    }

    cellaris.logStr("6. Cross-app isolation verified (all app_beta.* & global accesses denied)!");
    cellaris.logStr("UCI Wasm guest completed successfully!");
}
