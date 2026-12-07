//! Layer A — Cellaris Declarative Service Manifest (`"cellaris.manifest"` TOML).
//!
//! Embedded directly inside a WebAssembly module's custom section named
//! `"cellaris.manifest"` as UTF-8 TOML. Freestanding-safe (zero heap allocation).
//!
//! Example manifest:
//! ```toml
//! id = "file-server"
//! description = "Server for file storage"
//!
//! [[provides]]
//! port = "output"
//!   [provides.protocol]
//!   id = "ufsi"
//!   version = "v1"
//!   capabilities = ["ufsi:Read", "ufsi:Traverse"]
//!
//! [[depends.required]]
//!   [depends.required.protocol]
//!   id = "ufsi"
//!   version = "v1"
//!   capabilities = ["ufsi:Read", "ufsi:Traverse"]
//!
//! [[depends.required]]
//! port = "logs"
//!   [depends.required.protocol]
//!   id = "ufsi"
//!   version = "v1"
//!   capabilities = ["ufsi:Traverse", "ufsi:Write", "ufsi:Append"]
//!
//! [[depends.optional]]
//! port = "web-api"
//!   [depends.optional.protocol]
//!   id = "uni"
//!   version = "v1"
//!   capabilities = ["uni:RegisterPort", "uni:TcpServe", "uni:TcpRead", "uni:TcpWrite"]
//! ```
const std = @import("std");
const wire = @import("wire.zig");
const auth = @import("auth.zig");

pub const custom_section_name = "cellaris.manifest";
pub const default_port_name = "default";

pub const max_id_len = 64;
pub const max_desc_len = 160;
pub const max_port_len = 32;
pub const max_cap_name_len = 40;
pub const max_caps_per_port = 12;
pub const max_provides = 8;
pub const max_depends = 16;

pub const ParseError = error{
    EmptyManifest,
    MalformedToml,
    MissingId,
    MissingProtocol,
    UnknownProtocol,
    InvalidVersion,
    UnknownCapability,
    DuplicatePort,
    TooManyPorts,
    TooManyCapabilities,
    ValueTooLong,
    InvalidKind,
    InvalidRestartPolicy,
};

pub const CapName = struct {
    buf: [max_cap_name_len]u8 = undefined,
    len: u8 = 0,

    pub fn slice(self: *const CapName) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn set(self: *CapName, s: []const u8) ParseError!void {
        if (s.len == 0 or s.len > max_cap_name_len) return error.ValueTooLong;
        @memcpy(self.buf[0..s.len], s);
        self.len = @intCast(s.len);
    }
};

pub const PortSpec = struct {
    port_buf: [max_port_len]u8 = undefined,
    port_len: u8 = 0,
    interface: wire.InterfaceId = .ufsi,
    interface_version: u16 = 1,
    has_protocol: bool = false,
    required: bool = true,
    rights: auth.Rights = .{},
    cap_names: [max_caps_per_port]CapName = undefined,
    cap_count: u8 = 0,

    pub fn init(required: bool) PortSpec {
        var ps: PortSpec = .{ .required = required };
        @memcpy(ps.port_buf[0..default_port_name.len], default_port_name);
        ps.port_len = default_port_name.len;
        return ps;
    }

    pub fn port(self: *const PortSpec) []const u8 {
        return self.port_buf[0..self.port_len];
    }

    pub fn setPort(self: *PortSpec, s: []const u8) ParseError!void {
        if (s.len == 0 or s.len > max_port_len) return error.ValueTooLong;
        @memcpy(self.port_buf[0..s.len], s);
        self.port_len = @intCast(s.len);
    }

    pub fn isDefaultPort(self: *const PortSpec) bool {
        return std.mem.eql(u8, self.port(), default_port_name);
    }

    pub fn addCapability(self: *PortSpec, cap_str: []const u8) ParseError!void {
        if (self.cap_count >= max_caps_per_port) return error.TooManyCapabilities;
        try self.cap_names[self.cap_count].set(cap_str);
        self.cap_count += 1;
    }

    pub fn capabilities(self: *const PortSpec) []const CapName {
        return self.cap_names[0..self.cap_count];
    }

    /// Resolves stored capability strings into `Rights` once `interface` is known.
    pub fn resolveRights(self: *PortSpec) ParseError!void {
        if (!self.has_protocol) return error.MissingProtocol;
        if (self.cap_count == 0) {
            self.rights = auth.Rights.read_write;
            return;
        }
        var acc: auth.Rights = .{};
        for (self.cap_names[0..self.cap_count]) |*cn| {
            const bit = auth.Rights.fromCapability(self.interface, cn.slice()) catch return error.UnknownCapability;
            acc = auth.Rights.merge(acc, bit);
        }
        self.rights = acc;
    }
};

pub const ServiceKindHint = enum(u8) {
    unspecified = 0,
    oneshot = 1,
    daemon = 2,
};

pub const RestartHint = enum(u8) {
    unspecified = 0,
    never = 1,
    on_failure = 2,
    always = 3,
};

pub const Manifest = struct {
    id_buf: [max_id_len]u8 = undefined,
    id_len: u8 = 0,
    desc_buf: [max_desc_len]u8 = undefined,
    desc_len: u8 = 0,
    kind_hint: ServiceKindHint = .unspecified,
    restart_hint: RestartHint = .unspecified,

    provides_buf: [max_provides]PortSpec = undefined,
    provides_count: u8 = 0,

    depends_buf: [max_depends]PortSpec = undefined,
    depends_count: u8 = 0,

    pub fn id(self: *const Manifest) []const u8 {
        return self.id_buf[0..self.id_len];
    }

    pub fn description(self: *const Manifest) []const u8 {
        return self.desc_buf[0..self.desc_len];
    }

    pub fn provides(self: *const Manifest) []const PortSpec {
        return self.provides_buf[0..self.provides_count];
    }

    pub fn depends(self: *const Manifest) []const PortSpec {
        return self.depends_buf[0..self.depends_count];
    }

    pub fn findDepend(self: *const Manifest, port_name: []const u8) ?*const PortSpec {
        for (self.depends_buf[0..self.depends_count]) |*d| {
            if (std.mem.eql(u8, d.port(), port_name)) return d;
        }
        return null;
    }

    pub fn findProvide(self: *const Manifest, port_name: []const u8) ?*const PortSpec {
        for (self.provides_buf[0..self.provides_count]) |*p| {
            if (std.mem.eql(u8, p.port(), port_name)) return p;
        }
        return null;
    }

    pub fn defaultIsDaemon(self: *const Manifest) bool {
        return switch (self.kind_hint) {
            .daemon => true,
            .oneshot => false,
            .unspecified => self.provides_count > 0,
        };
    }
};

pub const TargetUri = struct {
    interface: wire.InterfaceId,
    provider: []const u8,
    port: []const u8, // empty means "default" / sole port of provider
};

/// Parses a provider target URI of the form:
///   `<proto>://default`
///   `<proto>://<provider>`
///   `<proto>://<provider>/<port>`
pub fn parseTargetUri(uri: []const u8) ?TargetUri {
    const sep = std.mem.indexOf(u8, uri, "://") orelse return null;
    const proto_str = uri[0..sep];
    const iface = wire.InterfaceId.fromName(proto_str) orelse return null;
    const rest = uri[sep + 3 ..];
    if (rest.len == 0) return null;
    if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
        const prov = rest[0..slash];
        const port = rest[slash + 1 ..];
        if (prov.len == 0 or port.len == 0) return null;
        return .{ .interface = iface, .provider = prov, .port = port };
    }
    return .{ .interface = iface, .provider = rest, .port = "" };
}

const SectionKind = enum {
    root,
    provides,
    provides_protocol,
    depends_required,
    depends_required_protocol,
    depends_optional,
    depends_optional_protocol,
};

fn stripComment(line: []const u8) []const u8 {
    var in_quotes = false;
    var escape = false;
    for (line, 0..) |ch, idx| {
        if (escape) {
            escape = false;
            continue;
        }
        if (ch == '\\' and in_quotes) {
            escape = true;
            continue;
        }
        if (ch == '"') {
            in_quotes = !in_quotes;
            continue;
        }
        if (ch == '#' and !in_quotes) {
            return line[0..idx];
        }
    }
    return line;
}

fn parseQuotedString(raw: []const u8) ParseError![]const u8 {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len < 2 or s[0] != '"' or s[s.len - 1] != '"') return error.MalformedToml;
    return s[1 .. s.len - 1];
}

fn parseVersion(raw: []const u8) ParseError!u16 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    const inner = if (trimmed.len >= 2 and trimmed[0] == '"' and trimmed[trimmed.len - 1] == '"')
        trimmed[1 .. trimmed.len - 1]
    else
        trimmed;
    const num_str = if (inner.len > 1 and (inner[0] == 'v' or inner[0] == 'V')) inner[1..] else inner;
    const v = std.fmt.parseInt(u16, num_str, 10) catch return error.InvalidVersion;
    if (v == 0) return error.InvalidVersion;
    return v;
}

fn parseCapArrayItems(text: []const u8, target: *PortSpec) ParseError!void {
    var pos: usize = 0;
    while (pos < text.len) {
        // Skip whitespace and commas
        while (pos < text.len and (text[pos] == ' ' or text[pos] == '\t' or text[pos] == '\r' or text[pos] == '\n' or text[pos] == ',')) {
            pos += 1;
        }
        if (pos >= text.len) break;
        if (text[pos] != '"') return error.MalformedToml;
        pos += 1;
        const start = pos;
        while (pos < text.len and text[pos] != '"') {
            pos += 1;
        }
        if (pos >= text.len) return error.MalformedToml;
        const cap_str = text[start..pos];
        pos += 1;
        try target.addCapability(cap_str);
    }
}

/// Parses a UTF-8 TOML service manifest into a freestanding `Manifest`.
pub fn parse(toml: []const u8) ParseError!Manifest {
    if (std.mem.trim(u8, toml, " \t\r\n").len == 0) return error.EmptyManifest;

    var m: Manifest = .{};
    var section: SectionKind = .root;
    var cur_port: ?*PortSpec = null;

    var in_caps_array = false;
    var arr_buf: [2048]u8 = undefined;
    var arr_len: usize = 0;

    var lines = std.mem.splitScalar(u8, toml, '\n');
    while (lines.next()) |raw_line| {
        const clean = std.mem.trim(u8, stripComment(raw_line), " \t\r");
        if (clean.len == 0) continue;

        // Continuation of a multi-line `capabilities = [...]` array
        if (in_caps_array) {
            if (std.mem.indexOfScalar(u8, clean, ']')) |close_idx| {
                const before = clean[0..close_idx];
                if (arr_len + before.len + 1 > arr_buf.len) return error.ValueTooLong;
                @memcpy(arr_buf[arr_len..][0..before.len], before);
                arr_len += before.len;
                in_caps_array = false;
                const cp = cur_port orelse return error.MalformedToml;
                try parseCapArrayItems(arr_buf[0..arr_len], cp);
                arr_len = 0;
            } else {
                if (arr_len + clean.len + 1 > arr_buf.len) return error.ValueTooLong;
                @memcpy(arr_buf[arr_len..][0..clean.len], clean);
                arr_len += clean.len;
                arr_buf[arr_len] = ' ';
                arr_len += 1;
            }
            continue;
        }

        // Array-of-tables header: `[[...]]`
        if (std.mem.startsWith(u8, clean, "[[") and std.mem.endsWith(u8, clean, "]]")) {
            const hdr = std.mem.trim(u8, clean[2 .. clean.len - 2], " \t");
            if (std.mem.eql(u8, hdr, "provides")) {
                if (m.provides_count >= max_provides) return error.TooManyPorts;
                m.provides_buf[m.provides_count] = PortSpec.init(true);
                cur_port = &m.provides_buf[m.provides_count];
                m.provides_count += 1;
                section = .provides;
            } else if (std.mem.eql(u8, hdr, "depends.required") or std.mem.eql(u8, hdr, "depends.requred")) {
                if (m.depends_count >= max_depends) return error.TooManyPorts;
                m.depends_buf[m.depends_count] = PortSpec.init(true);
                cur_port = &m.depends_buf[m.depends_count];
                m.depends_count += 1;
                section = .depends_required;
            } else if (std.mem.eql(u8, hdr, "depends.optional")) {
                if (m.depends_count >= max_depends) return error.TooManyPorts;
                m.depends_buf[m.depends_count] = PortSpec.init(false);
                cur_port = &m.depends_buf[m.depends_count];
                m.depends_count += 1;
                section = .depends_optional;
            } else {
                return error.MalformedToml;
            }
            continue;
        }

        // Subtable header: `[...]`
        if (clean[0] == '[' and clean[clean.len - 1] == ']') {
            const hdr = std.mem.trim(u8, clean[1 .. clean.len - 1], " \t");
            if (std.mem.eql(u8, hdr, "provides.protocol")) {
                if (section != .provides and section != .provides_protocol) return error.MalformedToml;
                section = .provides_protocol;
            } else if (std.mem.eql(u8, hdr, "depends.required.protocol") or std.mem.eql(u8, hdr, "depends.requred.protocol")) {
                if (section != .depends_required and section != .depends_required_protocol) return error.MalformedToml;
                section = .depends_required_protocol;
            } else if (std.mem.eql(u8, hdr, "depends.optional.protocol")) {
                if (section != .depends_optional and section != .depends_optional_protocol) return error.MalformedToml;
                section = .depends_optional_protocol;
            } else {
                return error.MalformedToml;
            }
            continue;
        }

        // Key = Value
        const eq = std.mem.indexOfScalar(u8, clean, '=') orelse return error.MalformedToml;
        const key = std.mem.trim(u8, clean[0..eq], " \t");
        const val = std.mem.trim(u8, clean[eq + 1 ..], " \t");

        switch (section) {
            .root => {
                if (std.mem.eql(u8, key, "id")) {
                    const s = try parseQuotedString(val);
                    if (s.len == 0 or s.len > max_id_len) return error.ValueTooLong;
                    @memcpy(m.id_buf[0..s.len], s);
                    m.id_len = @intCast(s.len);
                } else if (std.mem.eql(u8, key, "description")) {
                    const s = try parseQuotedString(val);
                    if (s.len > max_desc_len) return error.ValueTooLong;
                    @memcpy(m.desc_buf[0..s.len], s);
                    m.desc_len = @intCast(s.len);
                } else if (std.mem.eql(u8, key, "kind")) {
                    const s = try parseQuotedString(val);
                    if (std.mem.eql(u8, s, "daemon")) {
                        m.kind_hint = .daemon;
                    } else if (std.mem.eql(u8, s, "oneshot")) {
                        m.kind_hint = .oneshot;
                    } else {
                        return error.InvalidKind;
                    }
                } else if (std.mem.eql(u8, key, "restart")) {
                    const s = try parseQuotedString(val);
                    if (std.mem.eql(u8, s, "never")) {
                        m.restart_hint = .never;
                    } else if (std.mem.eql(u8, s, "on-failure") or std.mem.eql(u8, s, "on_failure")) {
                        m.restart_hint = .on_failure;
                    } else if (std.mem.eql(u8, s, "always")) {
                        m.restart_hint = .always;
                    } else {
                        return error.InvalidRestartPolicy;
                    }
                } else {
                    return error.MalformedToml;
                }
            },
            .provides, .depends_required, .depends_optional => {
                const cp = cur_port orelse return error.MalformedToml;
                if (std.mem.eql(u8, key, "port")) {
                    try cp.setPort(try parseQuotedString(val));
                } else {
                    return error.MalformedToml;
                }
            },
            .provides_protocol, .depends_required_protocol, .depends_optional_protocol => {
                const cp = cur_port orelse return error.MalformedToml;
                if (std.mem.eql(u8, key, "id")) {
                    const s = try parseQuotedString(val);
                    cp.interface = wire.InterfaceId.fromName(s) orelse return error.UnknownProtocol;
                    cp.has_protocol = true;
                } else if (std.mem.eql(u8, key, "version")) {
                    cp.interface_version = try parseVersion(val);
                } else if (std.mem.eql(u8, key, "capabilities")) {
                    if (val.len == 0 or val[0] != '[') return error.MalformedToml;
                    if (std.mem.indexOfScalar(u8, val[1..], ']')) |rel_close| {
                        try parseCapArrayItems(val[1 .. 1 + rel_close], cp);
                    } else {
                        const tail = val[1..];
                        if (tail.len + 1 > arr_buf.len) return error.ValueTooLong;
                        @memcpy(arr_buf[0..tail.len], tail);
                        arr_len = tail.len;
                        arr_buf[arr_len] = ' ';
                        arr_len += 1;
                        in_caps_array = true;
                    }
                } else {
                    return error.MalformedToml;
                }
            },
        }
    }

    if (in_caps_array) return error.MalformedToml;
    if (m.id_len == 0) return error.MissingId;

    // Validate protocols, resolve capability bitmasks, and reject duplicate port names.
    for (m.provides_buf[0..m.provides_count], 0..) |*p, i| {
        try p.resolveRights();
        for (m.provides_buf[0..i]) |*prev| {
            if (std.mem.eql(u8, prev.port(), p.port())) return error.DuplicatePort;
        }
    }
    for (m.depends_buf[0..m.depends_count], 0..) |*d, i| {
        try d.resolveRights();
        for (m.depends_buf[0..i]) |*prev| {
            if (std.mem.eql(u8, prev.port(), d.port())) return error.DuplicatePort;
        }
    }

    return m;
}
