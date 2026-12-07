//! Layer A — Internal Cellaris Authorization & Capability Tokens.
//!
//! Provides cryptographically authenticated (HMAC-SHA256) capability tokens
//! binding a caller session to:
//!   * `subject`           — logical app/service identity (e.g. "app_alpha")
//!   * `interface`         — exact Cellaris interface authorized (e.g. `.uci`)
//!   * `interface_version` — exact interface version authorized
//!   * `scope`             — namespace prefix (e.g. "app_alpha.", or "*" for admin)
//!   * `rights`            — fine-grained operation bitmask (read/write/delete/list/admin)
//!   * `token_id`          — unique token identifier
//!   * `expires_at_ms`     — optional expiration timestamp (0 = non-expiring)
//!
//! Wire encoding (little-endian, canonical):
//!   token_id u64 | interface u16 | interface_version u16 | rights u16 |
//!   expires_at_ms u64 | subject_len u8 | subject | scope_len u8 | scope |
//!   mac [32]u8
const std = @import("std");
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const wire = @import("wire.zig");

pub const interface_id: wire.InterfaceId = .auth;
pub const version: u16 = 1;

pub const max_subject_len = 64;
pub const max_scope_len = 64;
pub const mac_len = HmacSha256.mac_length; // 32 bytes
pub const key_len = 32;
pub const max_encoded_len = 8 + 2 + 2 + 2 + 8 + 1 + max_subject_len + 1 + max_scope_len + mac_len;

pub const Opcode = enum(u16) {
    authenticate = 1,
};

pub const Rights = packed struct(u16) {
    read: bool = false,
    write: bool = false,
    delete: bool = false,
    list: bool = false,
    admin: bool = false,
    /// Append-only write capability (e.g. `ufsi:Append`: writes only at EOF, no truncate).
    append: bool = false,
    /// Listener / server bind capability (e.g. `uni:RegisterPort`, `uni:TcpServe`).
    serve: bool = false,
    /// Outbound connection capability (e.g. `uni:TcpConnect`).
    connect: bool = false,
    reserved: u8 = 0,

    pub const none: Rights = .{};
    pub const read_only: Rights = .{ .read = true, .list = true };
    pub const read_write: Rights = .{
        .read = true,
        .write = true,
        .delete = true,
        .list = true,
        .append = true,
        .serve = true,
        .connect = true,
    };
    pub const all: Rights = .{
        .read = true,
        .write = true,
        .delete = true,
        .list = true,
        .admin = true,
        .append = true,
        .serve = true,
        .connect = true,
    };

    pub fn parseString(s: []const u8) error{InvalidRights}!Rights {
        var r: Rights = .{};
        for (s) |ch| switch (ch) {
            'r' => r.read = true,
            'w' => r.write = true,
            'd' => r.delete = true,
            'l' => r.list = true,
            'a' => r.admin = true,
            'p' => r.append = true,
            's' => r.serve = true,
            'c' => r.connect = true,
            else => return error.InvalidRights,
        };
        return r;
    }

    pub fn toInt(r: Rights) u16 {
        return @bitCast(r);
    }

    pub fn fromInt(v: u16) Rights {
        return @bitCast(v);
    }

    pub fn merge(a: Rights, b: Rights) Rights {
        return @bitCast(@as(u16, @bitCast(a)) | @as(u16, @bitCast(b)));
    }

    pub fn intersect(a: Rights, b: Rights) Rights {
        if (a.admin) return b;
        if (b.admin) return a;
        return @bitCast(@as(u16, @bitCast(a)) & @as(u16, @bitCast(b)));
    }

    /// Returns true if `superset` satisfies every right requested by `subset`.
    pub fn satisfies(superset: Rights, subset: Rights) bool {
        if (superset.admin) return true;
        var eff = superset;
        // Full `write` implies `append` capability.
        if (eff.write) eff.append = true;
        const sup_bits: u16 = @bitCast(eff);
        const sub_bits: u16 = @bitCast(subset);
        return (sup_bits & sub_bits) == sub_bits;
    }

    /// Maps a declarative manifest capability token (e.g. `"ufsi:Read"`, `"ufsi:Append"`,
    /// `"uni:TcpServe"`, `"uci:Write"`) onto fine-grained `Rights` bits.
    pub fn fromCapability(iface: wire.InterfaceId, cap_name: []const u8) error{UnknownCapability}!Rights {
        // Strip optional "<iface>:" prefix (also tolerate minor prefix variations like "ufst:" for Traverse).
        const colon = std.mem.indexOfScalar(u8, cap_name, ':');
        const action = if (colon) |idx| cap_name[idx + 1 ..] else cap_name;
        const prefix = if (colon) |idx| cap_name[0..idx] else "";

        switch (iface) {
            .ufsi => {
                if (prefix.len > 0 and !std.mem.eql(u8, prefix, "ufsi") and !std.mem.eql(u8, prefix, "ufst")) {
                    return error.UnknownCapability;
                }
                if (std.mem.eql(u8, action, "Read") or
                    std.mem.eql(u8, action, "ReadByte") or
                    std.mem.eql(u8, action, "ReadStream"))
                {
                    return .{ .read = true };
                }
                if (std.mem.eql(u8, action, "Write") or std.mem.eql(u8, action, "WriteStream")) {
                    return .{ .write = true, .append = true };
                }
                if (std.mem.eql(u8, action, "Append")) {
                    return .{ .append = true };
                }
                if (std.mem.eql(u8, action, "Traverse") or
                    std.mem.eql(u8, action, "Travers") or
                    std.mem.eql(u8, action, "List") or
                    std.mem.eql(u8, action, "Stat"))
                {
                    return .{ .list = true };
                }
                if (std.mem.eql(u8, action, "Delete") or
                    std.mem.eql(u8, action, "Remove") or
                    std.mem.eql(u8, action, "Rename"))
                {
                    return .{ .delete = true };
                }
                if (std.mem.eql(u8, action, "Admin") or std.mem.eql(u8, action, "*")) {
                    return Rights.all;
                }
            },
            .uni => {
                if (prefix.len > 0 and !std.mem.eql(u8, prefix, "uni")) return error.UnknownCapability;
                if (std.mem.eql(u8, action, "RegisterPort") or
                    std.mem.eql(u8, action, "TcpServe") or
                    std.mem.eql(u8, action, "Listen") or
                    std.mem.eql(u8, action, "Accept"))
                {
                    return .{ .serve = true };
                }
                if (std.mem.eql(u8, action, "TcpRead") or std.mem.eql(u8, action, "Recv")) {
                    return .{ .read = true };
                }
                if (std.mem.eql(u8, action, "TcpWrite") or std.mem.eql(u8, action, "Send")) {
                    return .{ .write = true };
                }
                if (std.mem.eql(u8, action, "TcpConnect") or std.mem.eql(u8, action, "Connect")) {
                    return .{ .connect = true };
                }
                if (std.mem.eql(u8, action, "Admin") or std.mem.eql(u8, action, "*")) {
                    return Rights.all;
                }
            },
            .uci => {
                if (prefix.len > 0 and !std.mem.eql(u8, prefix, "uci")) return error.UnknownCapability;
                if (std.mem.eql(u8, action, "Read") or std.mem.eql(u8, action, "Get")) return .{ .read = true };
                if (std.mem.eql(u8, action, "Write") or std.mem.eql(u8, action, "Set")) return .{ .write = true };
                if (std.mem.eql(u8, action, "Delete")) return .{ .delete = true };
                if (std.mem.eql(u8, action, "List") or std.mem.eql(u8, action, "Traverse")) return .{ .list = true };
                if (std.mem.eql(u8, action, "Admin") or std.mem.eql(u8, action, "*")) return Rights.all;
            },
            .upi => {
                if (prefix.len > 0 and !std.mem.eql(u8, prefix, "upi")) return error.UnknownCapability;
                if (std.mem.eql(u8, action, "Read") or std.mem.eql(u8, action, "List") or std.mem.eql(u8, action, "Inspect")) {
                    return .{ .read = true, .list = true };
                }
                if (std.mem.eql(u8, action, "Spawn") or std.mem.eql(u8, action, "Control") or std.mem.eql(u8, action, "Manage")) {
                    return .{ .read = true, .write = true, .list = true };
                }
                if (std.mem.eql(u8, action, "Admin") or std.mem.eql(u8, action, "*")) return Rights.all;
            },
            .uconi => {
                if (prefix.len > 0 and !std.mem.eql(u8, prefix, "uconi")) return error.UnknownCapability;
                if (std.mem.eql(u8, action, "Read")) return .{ .read = true };
                if (std.mem.eql(u8, action, "Write")) return .{ .write = true };
                if (std.mem.eql(u8, action, "Admin") or std.mem.eql(u8, action, "*")) return Rights.all;
            },
            .uti => {
                return Rights.all;
            },
            else => {
                if (std.mem.eql(u8, action, "Read")) return .{ .read = true };
                if (std.mem.eql(u8, action, "Write")) return .{ .write = true };
                if (std.mem.eql(u8, action, "Admin") or std.mem.eql(u8, action, "*")) return Rights.all;
            },
        }
        return error.UnknownCapability;
    }

    pub fn formatShort(r: Rights, out: []u8) []const u8 {
        var pos: usize = 0;
        if (r.admin) {
            if (pos < out.len) { out[pos] = 'a'; pos += 1; }
            return out[0..pos];
        }
        if (r.read and pos < out.len) { out[pos] = 'r'; pos += 1; }
        if (r.write and pos < out.len) { out[pos] = 'w'; pos += 1; }
        if (r.append and !r.write and pos < out.len) { out[pos] = 'p'; pos += 1; }
        if (r.delete and pos < out.len) { out[pos] = 'd'; pos += 1; }
        if (r.list and pos < out.len) { out[pos] = 'l'; pos += 1; }
        if (r.serve and pos < out.len) { out[pos] = 's'; pos += 1; }
        if (r.connect and pos < out.len) { out[pos] = 'c'; pos += 1; }
        if (pos == 0 and out.len > 0) {
            out[0] = '-';
            pos = 1;
        }
        return out[0..pos];
    }
};

pub const RightKind = enum { read, write, delete, list, admin, append, serve, connect };

/// Verified identity and authorization scope attached to an authenticated session.
pub const Principal = struct {
    token_id: u64 = 0,
    rights: Rights = .{},
    subject_buf: [max_subject_len]u8 = undefined,
    subject_len: u8 = 0,
    scope_buf: [max_scope_len]u8 = undefined,
    scope_len: u8 = 0,

    pub fn subject(self: *const Principal) []const u8 {
        return self.subject_buf[0..self.subject_len];
    }

    pub fn scope(self: *const Principal) []const u8 {
        return self.scope_buf[0..self.scope_len];
    }

    pub fn hasRight(self: *const Principal, right: RightKind) bool {
        if (self.rights.admin) return true;
        return switch (right) {
            .read => self.rights.read,
            .write => self.rights.write,
            .delete => self.rights.delete,
            .list => self.rights.list,
            .admin => self.rights.admin,
            .append => self.rights.append or self.rights.write,
            .serve => self.rights.serve,
            .connect => self.rights.connect,
        };
    }

    /// Checks whether this principal is allowed to operate on `key` with `right`.
    /// Scope `"*"` matches all keys; any other scope requires `key` to start with `scope`.
    pub fn allowsKey(self: *const Principal, key: []const u8, right: RightKind) bool {
        if (!self.hasRight(right)) return false;
        const sc = self.scope();
        if (std.mem.eql(u8, sc, "*")) return true;
        if (sc.len == 0) return false;
        return std.mem.startsWith(u8, key, sc);
    }

    /// Checks whether this principal is allowed to list keys under `prefix`.
    /// Prevents apps from enumerating keys outside their authorized namespace.
    pub fn allowsPrefix(self: *const Principal, prefix: []const u8, right: RightKind) bool {
        if (!self.hasRight(right)) return false;
        const sc = self.scope();
        if (std.mem.eql(u8, sc, "*")) return true;
        if (sc.len == 0) return false;
        return std.mem.startsWith(u8, prefix, sc);
    }
};

pub const Token = struct {
    token_id: u64,
    interface: wire.InterfaceId,
    interface_version: u16,
    rights: Rights,
    expires_at_ms: u64 = 0,
    subject_buf: [max_subject_len]u8 = undefined,
    subject_len: u8 = 0,
    scope_buf: [max_scope_len]u8 = undefined,
    scope_len: u8 = 0,
    mac: [mac_len]u8 = @splat(0),

    pub fn subject(self: *const Token) []const u8 {
        return self.subject_buf[0..self.subject_len];
    }

    pub fn scope(self: *const Token) []const u8 {
        return self.scope_buf[0..self.scope_len];
    }

    pub fn toPrincipal(self: *const Token) Principal {
        var p: Principal = .{
            .token_id = self.token_id,
            .rights = self.rights,
            .subject_len = self.subject_len,
            .scope_len = self.scope_len,
        };
        @memcpy(p.subject_buf[0..self.subject_len], self.subject());
        @memcpy(p.scope_buf[0..self.scope_len], self.scope());
        return p;
    }
};

pub const MintParams = struct {
    token_id: u64 = 1,
    interface: wire.InterfaceId,
    interface_version: u16,
    subject: []const u8,
    scope: []const u8,
    rights: Rights,
    expires_at_ms: u64 = 0,
};

pub const AuthError = error{
    InvalidSubject,
    InvalidScope,
    MalformedToken,
    InvalidSignature,
    InterfaceMismatch,
    TokenExpired,
};

/// Derives a 32-byte signing key from an arbitrary secret passphrase (for CLI/dev ergonomics).
pub fn deriveKey(secret: []const u8) [key_len]u8 {
    var out: [key_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(secret, &out, .{});
    return out;
}

pub fn validSubject(s: []const u8) bool {
    if (s.len == 0 or s.len > max_subject_len) return false;
    for (s) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '_' or ch == '-' or ch == '.';
        if (!ok) return false;
    }
    return true;
}

pub fn validScope(s: []const u8) bool {
    if (std.mem.eql(u8, s, "*")) return true;
    if (s.len == 0 or s.len > max_scope_len) return false;
    for (s) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '_' or ch == '-' or ch == '.' or ch == '/' or ch == ':';
        if (!ok) return false;
    }
    return true;
}

/// Mints a signed Cellaris capability token using HMAC-SHA256.
pub fn mintToken(secret_key: *const [key_len]u8, params: MintParams) AuthError!Token {
    if (!validSubject(params.subject)) return error.InvalidSubject;
    if (!validScope(params.scope)) return error.InvalidScope;

    var tok: Token = .{
        .token_id = params.token_id,
        .interface = params.interface,
        .interface_version = params.interface_version,
        .rights = params.rights,
        .expires_at_ms = params.expires_at_ms,
        .subject_len = @intCast(params.subject.len),
        .scope_len = @intCast(params.scope.len),
    };
    @memcpy(tok.subject_buf[0..params.subject.len], params.subject);
    @memcpy(tok.scope_buf[0..params.scope.len], params.scope);
    tok.mac = computeMac(secret_key, &tok);
    return tok;
}

/// Encodes a signed token into canonical wire bytes.
pub fn encodeToken(tok: *const Token, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    try encodeBody(&e, tok);
    try e.bytes(&tok.mac);
    return e.written();
}

/// Decodes a token from untrusted wire bytes (does NOT verify MAC yet).
pub fn decodeToken(bytes: []const u8) AuthError!Token {
    var d: wire.Decoder = .{ .bytes = bytes };
    const token_id = d.int(u64) catch return error.MalformedToken;
    const iface: wire.InterfaceId = @enumFromInt(d.int(u16) catch return error.MalformedToken);
    const iface_ver = d.int(u16) catch return error.MalformedToken;
    const rights: Rights = @bitCast(d.int(u16) catch return error.MalformedToken);
    if (rights.reserved != 0) return error.MalformedToken;
    const expires_at_ms = d.int(u64) catch return error.MalformedToken;

    const sub_len = d.int(u8) catch return error.MalformedToken;
    const sub = d.take(sub_len) catch return error.MalformedToken;
    if (!validSubject(sub)) return error.InvalidSubject;

    const sc_len = d.int(u8) catch return error.MalformedToken;
    const sc = d.take(sc_len) catch return error.MalformedToken;
    if (!validScope(sc)) return error.InvalidScope;

    const mac_slice = d.take(mac_len) catch return error.MalformedToken;
    d.finish() catch return error.MalformedToken;

    var tok: Token = .{
        .token_id = token_id,
        .interface = iface,
        .interface_version = iface_ver,
        .rights = rights,
        .expires_at_ms = expires_at_ms,
        .subject_len = sub_len,
        .scope_len = sc_len,
    };
    @memcpy(tok.subject_buf[0..sub_len], sub);
    @memcpy(tok.scope_buf[0..sc_len], sc);
    @memcpy(&tok.mac, mac_slice);
    return tok;
}

/// Verifies token MAC (constant-time), target interface/version, and optional expiry.
/// Pass `now_ms = 0` to skip wall-clock expiration check (or pass current epoch ms).
pub fn verifyToken(
    secret_key: *const [key_len]u8,
    tok: *const Token,
    expected_interface: wire.InterfaceId,
    expected_version: u16,
    now_ms: u64,
) AuthError!Principal {
    const expected_mac = computeMac(secret_key, tok);
    if (!std.crypto.timing_safe.eql([mac_len]u8, expected_mac, tok.mac)) {
        return error.InvalidSignature;
    }
    if (tok.interface != expected_interface or tok.interface_version != expected_version) {
        return error.InterfaceMismatch;
    }
    if (tok.expires_at_ms != 0 and now_ms != 0 and now_ms > tok.expires_at_ms) {
        return error.TokenExpired;
    }
    return tok.toPrincipal();
}

fn encodeBody(e: *wire.Encoder, tok: *const Token) wire.Encoder.Error!void {
    try e.int(u64, tok.token_id);
    try e.int(u16, @intFromEnum(tok.interface));
    try e.int(u16, tok.interface_version);
    try e.int(u16, @bitCast(tok.rights));
    try e.int(u64, tok.expires_at_ms);
    try e.int(u8, tok.subject_len);
    try e.bytes(tok.subject());
    try e.int(u8, tok.scope_len);
    try e.bytes(tok.scope());
}

fn computeMac(secret_key: *const [key_len]u8, tok: *const Token) [mac_len]u8 {
    var body_buf: [max_encoded_len]u8 = undefined;
    var e: wire.Encoder = .{ .buf = &body_buf };
    encodeBody(&e, tok) catch unreachable;
    var mac: [mac_len]u8 = undefined;
    HmacSha256.create(&mac, e.written(), secret_key);
    return mac;
}
