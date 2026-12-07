const std = @import("std");
const cellaris = @import("cellaris");
const build_options = @import("build_options");
const wire = cellaris.wire;
const auth = cellaris.auth;
const uci = cellaris.uci;
const kvconfig = cellaris.kvconfig;
const exec_host = cellaris.exec_host;
const wasm = cellaris.wasm;

const LocalKvCtx = struct {
    store: *kvconfig.KvConfig,
    session: kvconfig.SessionState = undefined,

    fn dispatch(ctx_ptr: *anyopaque, opcode: u16, payload: []const u8, out: []u8) wire.DispatchResult {
        const self: *LocalKvCtx = @ptrCast(@alignCast(ctx_ptr));
        return self.store.handle(&self.session, opcode, payload, out);
    }
};

test "auth: mint, encode, decode, verify, and tamper detection" {
    const key = auth.deriveKey("kernel-master-secret");
    const wrong_key = auth.deriveKey("attacker-secret");

    const tok = try auth.mintToken(&key, .{
        .token_id = 42,
        .interface = .uci,
        .interface_version = 1,
        .subject = "app_notes",
        .scope = "app_notes.",
        .rights = auth.Rights.read_write,
        .expires_at_ms = 1_000_000,
    });

    var buf: [auth.max_encoded_len]u8 = undefined;
    const raw = try auth.encodeToken(&tok, &buf);
    const decoded = try auth.decodeToken(raw);

    // Valid verification
    const p = try auth.verifyToken(&key, &decoded, .uci, 1, 500_000);
    try std.testing.expectEqualStrings("app_notes", p.subject());
    try std.testing.expectEqualStrings("app_notes.", p.scope());
    try std.testing.expect(p.allowsKey("app_notes.theme", .read));
    try std.testing.expect(p.allowsKey("app_notes.theme", .write));
    try std.testing.expect(!p.allowsKey("app_other.theme", .read));
    try std.testing.expect(!p.allowsPrefix("", .list));

    // Wrong key fails
    try std.testing.expectError(error.InvalidSignature, auth.verifyToken(&wrong_key, &decoded, .uci, 1, 500_000));

    // Wrong interface / version fails
    try std.testing.expectError(error.InterfaceMismatch, auth.verifyToken(&key, &decoded, .ufsi, 1, 500_000));
    try std.testing.expectError(error.InterfaceMismatch, auth.verifyToken(&key, &decoded, .uci, 2, 500_000));

    // Expired token fails
    try std.testing.expectError(error.TokenExpired, auth.verifyToken(&key, &decoded, .uci, 1, 1_000_001));

    // Tampering with rights or scope fails HMAC check
    var tampered = decoded;
    tampered.rights.admin = true;
    try std.testing.expectError(error.InvalidSignature, auth.verifyToken(&key, &tampered, .uci, 1, 500_000));

    var tampered_scope = decoded;
    tampered_scope.scope_buf[0] = '*';
    tampered_scope.scope_len = 1;
    try std.testing.expectError(error.InvalidSignature, auth.verifyToken(&key, &tampered_scope, .uci, 1, 500_000));
}

test "uci: key validation and codec round-trips" {
    try std.testing.expect(uci.validKey("app_a.theme"));
    try std.testing.expect(uci.validKey("app-a.ui.font_size"));
    try std.testing.expect(!uci.validKey(""));
    try std.testing.expect(!uci.validKey(".leading"));
    try std.testing.expect(!uci.validKey("trailing."));
    try std.testing.expect(!uci.validKey("double..dot"));
    try std.testing.expect(!uci.validKey("bad/slash"));
    try std.testing.expect(!uci.validKey("has space"));

    try std.testing.expect(uci.validPrefix(""));
    try std.testing.expect(uci.validPrefix("app_a."));
    try std.testing.expect(!uci.validPrefix(".bad"));
    try std.testing.expect(!uci.validPrefix("a..b"));

    var buf: [512]u8 = undefined;

    const set_enc = try uci.encodeRequest(.{ .set = .{ .key = "app_a.k", .value = "hello" } }, &buf);
    const set_dec = try uci.decodeRequest(@intFromEnum(uci.Opcode.set), set_enc);
    try std.testing.expectEqualStrings("app_a.k", set_dec.set.key);
    try std.testing.expectEqualStrings("hello", set_dec.set.value);

    const list_enc = try uci.encodeListResult(&.{ "app_a.k1", "app_a.k2" }, &buf);
    const list_dec = try uci.decodeResult(.list, list_enc);
    try std.testing.expectEqual(@as(u16, 2), list_dec.list.count);
    var it = list_dec.list.iterator();
    try std.testing.expectEqualStrings("app_a.k1", it.next().?);
    try std.testing.expectEqualStrings("app_a.k2", it.next().?);
    try std.testing.expect(it.next() == null);
}

test "kvconfig: strict per-session principal isolation and rights enforcement" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const key = auth.deriveKey("kv-test-secret");

    var store = kvconfig.KvConfig.init(gpa, io, .{});
    defer store.deinit();
    try store.seed("app_b.secret", "do-not-leak");

    // 1. Unauthenticated session fails
    var anon_sess: kvconfig.SessionState = undefined;
    store.initSession(&anon_sess);
    defer store.deinitSession(&anon_sess);
    var out: [64]u8 = undefined;
    try std.testing.expectError(error.Unauthenticated, store.get(&anon_sess, "app_b.secret", &out));

    // 2. app_a session (read_write on "app_a.")
    var sess_a: kvconfig.SessionState = undefined;
    store.initSession(&sess_a);
    defer store.deinitSession(&sess_a);
    const tok_a = try auth.mintToken(&key, .{
        .interface = .uci,
        .interface_version = 1,
        .subject = "app_a",
        .scope = "app_a.",
        .rights = auth.Rights.read_write,
    });
    store.onAuthenticated(&sess_a, try auth.verifyToken(&key, &tok_a, .uci, 1, 0));

    try store.set(&sess_a, "app_a.color", "blue");
    const gr = try store.get(&sess_a, "app_a.color", &out);
    try std.testing.expect(gr.exists);
    try std.testing.expectEqualStrings("blue", out[0..gr.len]);

    // Cross-namespace denied
    try std.testing.expectError(error.PermissionDenied, store.get(&sess_a, "app_b.secret", &out));
    try std.testing.expectError(error.PermissionDenied, store.set(&sess_a, "app_b.pwn", "1"));
    try std.testing.expectError(error.PermissionDenied, store.delete(&sess_a, "app_b.secret"));
    var list_out: [256]u8 = undefined;
    try std.testing.expectError(error.PermissionDenied, store.listEncoded(&sess_a, "app_b.", &list_out));
    try std.testing.expectError(error.PermissionDenied, store.listEncoded(&sess_a, "", &list_out));

    // 3. Read-only session on "app_a."
    var sess_ro: kvconfig.SessionState = undefined;
    store.initSession(&sess_ro);
    defer store.deinitSession(&sess_ro);
    const tok_ro = try auth.mintToken(&key, .{
        .interface = .uci,
        .interface_version = 1,
        .subject = "app_a_reader",
        .scope = "app_a.",
        .rights = auth.Rights.read_only,
    });
    store.onAuthenticated(&sess_ro, try auth.verifyToken(&key, &tok_ro, .uci, 1, 0));

    const gr_ro = try store.get(&sess_ro, "app_a.color", &out);
    try std.testing.expect(gr_ro.exists);
    try std.testing.expectError(error.PermissionDenied, store.set(&sess_ro, "app_a.color", "red"));
    try std.testing.expectError(error.PermissionDenied, store.delete(&sess_ro, "app_a.color"));

    // 4. Admin session (scope="*") can read both namespaces
    var sess_admin: kvconfig.SessionState = undefined;
    store.initSession(&sess_admin);
    defer store.deinitSession(&sess_admin);
    const tok_admin = try auth.mintToken(&key, .{
        .interface = .uci,
        .interface_version = 1,
        .subject = "system.admin",
        .scope = "*",
        .rights = auth.Rights.all,
    });
    store.onAuthenticated(&sess_admin, try auth.verifyToken(&key, &tok_admin, .uci, 1, 0));
    const gr_adm = try store.get(&sess_admin, "app_b.secret", &out);
    try std.testing.expectEqualStrings("do-not-leak", out[0..gr_adm.len]);
}

test "wasm guest + uci: sandboxed uci-app.wasm is strictly isolated to app_alpha.*" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const key = auth.deriveKey("wasm-uci-secret");

    const wasm_bytes = try std.Io.Dir.cwd().readFileAlloc(io, build_options.uci_app_wasm_path, gpa, .limited(8 * 1024 * 1024));
    defer gpa.free(wasm_bytes);

    var store = kvconfig.KvConfig.init(gpa, io, .{});
    defer store.deinit();
    try store.seed("app_beta.secret", "beta-only-secret");

    var ctx: LocalKvCtx = .{ .store = &store };
    store.initSession(&ctx.session);
    defer store.deinitSession(&ctx.session);

    const tok = try auth.mintToken(&key, .{
        .token_id = 7,
        .interface = .uci,
        .interface_version = 1,
        .subject = "app_alpha",
        .scope = "app_alpha.",
        .rights = auth.Rights.read_write,
    });
    store.onAuthenticated(&ctx.session, try auth.verifyToken(&key, &tok, .uci, 1, 0));

    var local_ep = try exec_host.LocalEndpoint.init(gpa, &ctx, LocalKvCtx.dispatch, 32);
    defer local_ep.deinit();

    var host_env = exec_host.Host.init(gpa, .{ .log_enabled = true });
    defer host_env.deinit();
    _ = try host_env.grantCapability(.{
        .interface = uci.interface_id,
        .interface_version = uci.version,
        .target = .{ .local = &local_ep },
    });

    const res = try wasm.execute(gpa, wasm_bytes, &host_env, .{}, .{ .fuel = 5_000_000 });
    try std.testing.expectEqual(@as(i32, 0), res.exit_code);
    try std.testing.expect(std.mem.indexOf(u8, host_env.capturedLogs(), "UCI Wasm guest completed successfully!") != null);

    // Verify backend state via admin session
    var admin_sess: kvconfig.SessionState = undefined;
    store.initSession(&admin_sess);
    defer store.deinitSession(&admin_sess);
    const admin_tok = try auth.mintToken(&key, .{
        .interface = .uci,
        .interface_version = 1,
        .subject = "admin",
        .scope = "*",
        .rights = auth.Rights.all,
    });
    store.onAuthenticated(&admin_sess, try auth.verifyToken(&key, &admin_tok, .uci, 1, 0));

    var val_buf: [64]u8 = undefined;
    const alpha_theme = try store.get(&admin_sess, "app_alpha.ui.theme", &val_buf);
    try std.testing.expect(alpha_theme.exists);
    try std.testing.expectEqualStrings("dark", val_buf[0..alpha_theme.len]);

    const beta_secret = try store.get(&admin_sess, "app_beta.secret", &val_buf);
    try std.testing.expect(beta_secret.exists);
    try std.testing.expectEqualStrings("beta-only-secret", val_buf[0..beta_secret.len]);
}
