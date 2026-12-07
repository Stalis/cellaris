//! Layer A — UPI v1 (Unified Process & Service Interface) operations and codec.
//!
//! In Cellaris, the kernel itself is the service manager (no separate initd/systemd).
//! Every process is a managed service — either a built-in `.kernel` facility,
//! a `.oneshot` task, or a long-lived `.daemon` with optional restart supervision.
//!
//! Payload encodings (little-endian, canonical, trailing bytes rejected):
//!
//!   SPAWN req: kind u8 | restart_policy u8 | fuel u64 (0 = unlimited) |
//!              name_len u16 | name | module_len u16 | module_path |
//!              grant_count u8 | [iface u16 | ver u16 | rights u16 | scope_len u8 | scope]*
//!         ok : service_id u64
//!   LIST  req: (empty)
//!         ok : count u16 | [ServiceInfo]*
//!   INFO  req: service_id u64
//!         ok : ServiceInfo
//!   WAIT  req: service_id u64
//!         ok : state u8 | exit_code i32 | instructions u64 | goroutines u32
//!   STOP    req: service_id u64
//!           ok : (empty)
//!   LOGS    req: service_id u64 | offset u32 | max_len u32
//!           ok : total_len u32 | data_len u32 | data
//!   RESTART req: service_id u64
//!           ok : (empty)
//!
//!   ServiceInfo:
//!     service_id u64 | kind u8 | state u8 | restart_policy u8 | exit_code i32 |
//!     goroutines u32 | restarts u32 | instructions u64 | peak_mem_bytes u64 |
//!     name_len u16 | name | module_len u16 | module
const std = @import("std");
const wire = @import("../core/wire.zig");
const auth = @import("../core/auth.zig");

pub const interface_id: wire.InterfaceId = .upi;
pub const version: u16 = 1;

pub const max_name_len = 64;
pub const max_module_len = 255;
pub const max_port_len = 32;
pub const max_target_len = 128;
pub const max_grants: u8 = 16;
pub const max_logs_chunk: u32 = 16 * 1024;

pub const ServiceId = u64;

pub const ServiceKind = enum(u8) {
    kernel = 0,
    oneshot = 1,
    daemon = 2,
};

pub const RestartPolicy = enum(u8) {
    never = 0,
    on_failure = 1,
    always = 2,
};

pub const ServiceState = enum(u8) {
    starting = 1,
    running = 2,
    exited = 3,
    failed = 4,
    killed = 5,

    pub fn isTerminal(s: ServiceState) bool {
        return switch (s) {
            .exited, .failed, .killed => true,
            else => false,
        };
    }
};

pub const Opcode = enum(u16) {
    spawn = 1,
    list = 2,
    info = 3,
    wait = 4,
    stop = 5,
    logs = 6,
    restart = 7,
    register = 8,
    inspect = 9,
    bind = 10,
    unbind = 11,
    providers = 12,
    create_volume = 13,
    set_default = 14,
    start_unit = 15,
    load_module = 16,
    unload_module = 17,
    list_modules = 18,
    clone_unit = 19,
};

pub const CapGrant = struct {
    interface: wire.InterfaceId,
    interface_version: u16 = 1,
    rights: auth.Rights = auth.Rights.read_write,
    scope: []const u8 = "*",
    /// Guest-visible named port (e.g. `"default"`, `"logs"`, `"web-api"`).
    port: []const u8 = "default",
    /// Target provider URI (e.g. `"ufsi://logs"`, `"ufsi://my-fs/output"`). Empty means `<proto>://default`.
    target: []const u8 = "",
};

pub const RegisterRequest = struct {
    /// 0 = auto (from manifest), 1 = oneshot, 2 = daemon
    kind_hint: u8 = 0,
    /// 0 = auto (from manifest), 1 = never, 2 = on_failure, 3 = always
    restart_hint: u8 = 0,
    name: []const u8,
    module_path: []const u8,
};

pub const CloneRequest = struct {
    /// 0 = keep source kind, 1 = oneshot, 2 = daemon
    kind_hint: u8 = 0,
    /// 0 = keep source restart policy, 1 = never, 2 = on_failure, 3 = always
    restart_hint: u8 = 0,
    source_name: []const u8,
    new_name: []const u8,
};

pub const BindRequest = struct {
    service_name: []const u8,
    port_name: []const u8,
    target_uri: []const u8,
    scope: []const u8 = "*",
    /// 0 = derive from manifest & provider capabilities; nonzero = explicit override (capped by manifest/provider).
    rights_override: u16 = 0,
};

pub const SpawnRequest = struct {
    kind: ServiceKind = .oneshot,
    restart_policy: RestartPolicy = .never,
    /// 0 = unlimited fuel (default for daemons); >0 = instruction budget.
    fuel: u64 = 0,
    name: []const u8,
    module_path: []const u8,
    grants: []const CapGrant = &.{},
};

pub const DecodedSpawnRequest = struct {
    kind: ServiceKind,
    restart_policy: RestartPolicy,
    fuel: u64,
    name: []const u8,
    module_path: []const u8,
    grant_count: u8,
    grants_buf: [max_grants]CapGrant = undefined,

    pub fn grants(self: *const DecodedSpawnRequest) []const CapGrant {
        return self.grants_buf[0..self.grant_count];
    }
};

pub const ServiceInfo = struct {
    id: ServiceId,
    kind: ServiceKind,
    state: ServiceState,
    restart_policy: RestartPolicy = .never,
    exit_code: i32,
    goroutines: u32,
    restarts: u32 = 0,
    instructions: u64,
    peak_mem_bytes: u64 = 0,
    name: []const u8,
    module_path: []const u8,
};

pub const WaitResult = struct {
    state: ServiceState,
    exit_code: i32,
    instructions: u64,
    goroutines: u32,
};

pub const LogsResult = struct {
    total_len: u32,
    data: []const u8,
};

/// Zero-allocation iterator over encoded `ServiceInfo` entries returned by `LIST`.
pub const ServiceList = struct {
    count: u16,
    raw_entries: []const u8,

    pub const Iterator = struct {
        d: wire.Decoder,
        remaining: u16,

        pub fn next(self: *Iterator) ?ServiceInfo {
            if (self.remaining == 0) return null;
            const info = decodeServiceInfo(&self.d) catch return null;
            self.remaining -= 1;
            return info;
        }
    };

    pub fn iterator(self: ServiceList) Iterator {
        return .{ .d = .{ .bytes = self.raw_entries }, .remaining = self.count };
    }
};

pub const Request = union(Opcode) {
    spawn: SpawnRequest,
    list: void,
    info: struct { id: ServiceId },
    wait: struct { id: ServiceId },
    stop: struct { id: ServiceId },
    logs: struct { id: ServiceId, offset: u32 = 0, max_len: u32 = 4096 },
    restart: struct { id: ServiceId },
    register: RegisterRequest,
    inspect: struct { target: []const u8 },
    bind: BindRequest,
    unbind: struct { service_name: []const u8, port_name: []const u8 },
    providers: void,
    create_volume: struct { name: []const u8 },
    set_default: struct { interface: wire.InterfaceId, target_uri: []const u8 },
    start_unit: struct { name: []const u8 },
    load_module: struct { path: []const u8, alias: []const u8 = "" },
    unload_module: struct { name: []const u8 },
    list_modules: void,
    clone_unit: CloneRequest,
};

pub const DecodedRequest = union(Opcode) {
    spawn: DecodedSpawnRequest,
    list: void,
    info: struct { id: ServiceId },
    wait: struct { id: ServiceId },
    stop: struct { id: ServiceId },
    logs: struct { id: ServiceId, offset: u32, max_len: u32 },
    restart: struct { id: ServiceId },
    register: RegisterRequest,
    inspect: struct { target: []const u8 },
    bind: BindRequest,
    unbind: struct { service_name: []const u8, port_name: []const u8 },
    providers: void,
    create_volume: struct { name: []const u8 },
    set_default: struct { interface: wire.InterfaceId, target_uri: []const u8 },
    start_unit: struct { name: []const u8 },
    load_module: struct { path: []const u8, alias: []const u8 },
    unload_module: struct { name: []const u8 },
    list_modules: void,
    clone_unit: CloneRequest,
};

pub const Result = union(Opcode) {
    spawn: ServiceId,
    list: ServiceList,
    info: ServiceInfo,
    wait: WaitResult,
    stop: void,
    logs: LogsResult,
    restart: void,
    register: []const u8,
    inspect: []const u8,
    bind: []const u8,
    unbind: void,
    providers: []const u8,
    create_volume: void,
    set_default: void,
    start_unit: ServiceId,
    load_module: []const u8,
    unload_module: void,
    list_modules: []const u8,
    clone_unit: []const u8,
};

pub const DecodeError = error{
    UnknownOperation,
    Malformed,
    InvalidArgument,
};

pub fn errorCode(err: DecodeError) wire.ErrorCode {
    return switch (err) {
        error.UnknownOperation => .unknown_operation,
        error.Malformed => .malformed_message,
        error.InvalidArgument => .invalid_argument,
    };
}

pub fn encodeRequest(req: Request, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    switch (req) {
        .spawn => |r| {
            try e.int(u8, @intFromEnum(r.kind));
            try e.int(u8, @intFromEnum(r.restart_policy));
            try e.int(u64, r.fuel);
            try e.int(u16, @intCast(r.name.len));
            try e.bytes(r.name);
            try e.int(u16, @intCast(r.module_path.len));
            try e.bytes(r.module_path);
            try e.int(u8, @intCast(r.grants.len));
            for (r.grants) |g| {
                try e.int(u16, @intFromEnum(g.interface));
                try e.int(u16, g.interface_version);
                try e.int(u16, @bitCast(g.rights));
                try e.int(u8, @intCast(g.scope.len));
                try e.bytes(g.scope);
                try e.int(u8, @intCast(g.port.len));
                try e.bytes(g.port);
                try e.int(u8, @intCast(g.target.len));
                try e.bytes(g.target);
            }
        },
        .list => {},
        .info => |r| try e.int(u64, r.id),
        .wait => |r| try e.int(u64, r.id),
        .stop => |r| try e.int(u64, r.id),
        .logs => |r| {
            try e.int(u64, r.id);
            try e.int(u32, r.offset);
            try e.int(u32, r.max_len);
        },
        .restart => |r| try e.int(u64, r.id),
        .register => |r| {
            try e.int(u8, r.kind_hint);
            try e.int(u8, r.restart_hint);
            try e.int(u16, @intCast(r.name.len));
            try e.bytes(r.name);
            try e.int(u16, @intCast(r.module_path.len));
            try e.bytes(r.module_path);
        },
        .inspect => |r| {
            try e.int(u16, @intCast(r.target.len));
            try e.bytes(r.target);
        },
        .bind => |r| {
            try e.int(u16, @intCast(r.service_name.len));
            try e.bytes(r.service_name);
            try e.int(u8, @intCast(r.port_name.len));
            try e.bytes(r.port_name);
            try e.int(u16, @intCast(r.target_uri.len));
            try e.bytes(r.target_uri);
            try e.int(u8, @intCast(r.scope.len));
            try e.bytes(r.scope);
            try e.int(u16, r.rights_override);
        },
        .unbind => |r| {
            try e.int(u16, @intCast(r.service_name.len));
            try e.bytes(r.service_name);
            try e.int(u8, @intCast(r.port_name.len));
            try e.bytes(r.port_name);
        },
        .providers => {},
        .create_volume => |r| {
            try e.int(u16, @intCast(r.name.len));
            try e.bytes(r.name);
        },
        .set_default => |r| {
            try e.int(u16, @intFromEnum(r.interface));
            try e.int(u16, @intCast(r.target_uri.len));
            try e.bytes(r.target_uri);
        },
        .start_unit => |r| {
            try e.int(u16, @intCast(r.name.len));
            try e.bytes(r.name);
        },
        .load_module => |r| {
            try e.int(u16, @intCast(r.path.len));
            try e.bytes(r.path);
            try e.int(u16, @intCast(r.alias.len));
            try e.bytes(r.alias);
        },
        .unload_module => |r| {
            try e.int(u16, @intCast(r.name.len));
            try e.bytes(r.name);
        },
        .list_modules => {},
        .clone_unit => |r| {
            try e.int(u8, r.kind_hint);
            try e.int(u8, r.restart_hint);
            try e.int(u16, @intCast(r.source_name.len));
            try e.bytes(r.source_name);
            try e.int(u16, @intCast(r.new_name.len));
            try e.bytes(r.new_name);
        },
    }
    return e.written();
}

pub fn decodeRequest(opcode: u16, payload: []const u8) DecodeError!DecodedRequest {
    const op = std.enums.fromInt(Opcode, opcode) orelse return error.UnknownOperation;
    var d: wire.Decoder = .{ .bytes = payload };
    const req: DecodedRequest = switch (op) {
        .spawn => blk: {
            const kind = std.enums.fromInt(ServiceKind, try d.int(u8)) orelse return error.InvalidArgument;
            if (kind == .kernel) return error.InvalidArgument; // Guests cannot spawn kernel built-ins
            const restart = std.enums.fromInt(RestartPolicy, try d.int(u8)) orelse return error.InvalidArgument;
            const fuel = try d.int(u64);
            const nlen = try d.int(u16);
            const name = try d.take(nlen);
            if (!auth.validSubject(name)) return error.InvalidArgument;
            const mlen = try d.int(u16);
            const mod_path = try d.take(mlen);
            if (mod_path.len == 0 or mod_path.len > max_module_len) return error.InvalidArgument;
            const gcount = try d.int(u8);
            if (gcount > max_grants) return error.InvalidArgument;
            var sp: DecodedSpawnRequest = .{
                .kind = kind,
                .restart_policy = restart,
                .fuel = fuel,
                .name = name,
                .module_path = mod_path,
                .grant_count = gcount,
            };
            var i: u8 = 0;
            while (i < gcount) : (i += 1) {
                const iface: wire.InterfaceId = @enumFromInt(try d.int(u16));
                const ver = try d.int(u16);
                const rights: auth.Rights = @bitCast(try d.int(u16));
                if (rights.reserved != 0) return error.InvalidArgument;
                const slen = try d.int(u8);
                const sc = try d.take(slen);
                if (!auth.validScope(sc)) return error.InvalidArgument;
                const plen = try d.int(u8);
                const port = try d.take(plen);
                if (port.len == 0 or port.len > max_port_len) return error.InvalidArgument;
                const tlen = try d.int(u8);
                const tgt = try d.take(tlen);
                if (tgt.len > max_target_len) return error.InvalidArgument;
                sp.grants_buf[i] = .{
                    .interface = iface,
                    .interface_version = ver,
                    .rights = rights,
                    .scope = sc,
                    .port = port,
                    .target = tgt,
                };
            }
            break :blk .{ .spawn = sp };
        },
        .list => .list,
        .info => blk: {
            const id = try d.int(u64);
            if (id == 0) return error.InvalidArgument;
            break :blk .{ .info = .{ .id = id } };
        },
        .wait => blk: {
            const id = try d.int(u64);
            if (id == 0) return error.InvalidArgument;
            break :blk .{ .wait = .{ .id = id } };
        },
        .stop => blk: {
            const id = try d.int(u64);
            if (id == 0) return error.InvalidArgument;
            break :blk .{ .stop = .{ .id = id } };
        },
        .logs => blk: {
            const id = try d.int(u64);
            if (id == 0) return error.InvalidArgument;
            const off = try d.int(u32);
            const max_len = try d.int(u32);
            if (max_len > max_logs_chunk) return error.InvalidArgument;
            break :blk .{ .logs = .{ .id = id, .offset = off, .max_len = max_len } };
        },
        .restart => blk: {
            const id = try d.int(u64);
            if (id == 0) return error.InvalidArgument;
            break :blk .{ .restart = .{ .id = id } };
        },
        .register => blk: {
            const kind_hint = try d.int(u8);
            const restart_hint = try d.int(u8);
            const nlen = try d.int(u16);
            const name = try d.take(nlen);
            if (!auth.validSubject(name)) return error.InvalidArgument;
            const mlen = try d.int(u16);
            const mod_path = try d.take(mlen);
            if (mod_path.len == 0 or mod_path.len > max_module_len) return error.InvalidArgument;
            break :blk .{ .register = .{
                .kind_hint = kind_hint,
                .restart_hint = restart_hint,
                .name = name,
                .module_path = mod_path,
            } };
        },
        .inspect => blk: {
            const tlen = try d.int(u16);
            const target = try d.take(tlen);
            if (target.len == 0 or target.len > max_module_len) return error.InvalidArgument;
            break :blk .{ .inspect = .{ .target = target } };
        },
        .bind => blk: {
            const slen = try d.int(u16);
            const sname = try d.take(slen);
            if (!auth.validSubject(sname)) return error.InvalidArgument;
            const plen = try d.int(u8);
            const pname = try d.take(plen);
            if (pname.len == 0 or pname.len > max_port_len) return error.InvalidArgument;
            const tlen = try d.int(u16);
            const turi = try d.take(tlen);
            if (turi.len == 0 or turi.len > max_target_len) return error.InvalidArgument;
            const sclen = try d.int(u8);
            const sc = try d.take(sclen);
            if (!auth.validScope(sc)) return error.InvalidArgument;
            const rights_ovr = try d.int(u16);
            break :blk .{ .bind = .{
                .service_name = sname,
                .port_name = pname,
                .target_uri = turi,
                .scope = sc,
                .rights_override = rights_ovr,
            } };
        },
        .unbind => blk: {
            const slen = try d.int(u16);
            const sname = try d.take(slen);
            if (!auth.validSubject(sname)) return error.InvalidArgument;
            const plen = try d.int(u8);
            const pname = try d.take(plen);
            if (pname.len == 0 or pname.len > max_port_len) return error.InvalidArgument;
            break :blk .{ .unbind = .{ .service_name = sname, .port_name = pname } };
        },
        .providers => .providers,
        .create_volume => blk: {
            const nlen = try d.int(u16);
            const name = try d.take(nlen);
            if (!auth.validSubject(name)) return error.InvalidArgument;
            break :blk .{ .create_volume = .{ .name = name } };
        },
        .set_default => blk: {
            const iface: wire.InterfaceId = @enumFromInt(try d.int(u16));
            const tlen = try d.int(u16);
            const turi = try d.take(tlen);
            if (turi.len == 0 or turi.len > max_target_len) return error.InvalidArgument;
            break :blk .{ .set_default = .{ .interface = iface, .target_uri = turi } };
        },
        .start_unit => blk: {
            const nlen = try d.int(u16);
            const name = try d.take(nlen);
            if (!auth.validSubject(name)) return error.InvalidArgument;
            break :blk .{ .start_unit = .{ .name = name } };
        },
        .load_module => blk: {
            const plen = try d.int(u16);
            const path = try d.take(plen);
            if (path.len == 0 or path.len > max_module_len) return error.InvalidArgument;
            const alen = try d.int(u16);
            const alias = try d.take(alen);
            if (alias.len > 0 and !auth.validSubject(alias)) return error.InvalidArgument;
            break :blk .{ .load_module = .{ .path = path, .alias = alias } };
        },
        .unload_module => blk: {
            const nlen = try d.int(u16);
            const name = try d.take(nlen);
            if (!auth.validSubject(name)) return error.InvalidArgument;
            break :blk .{ .unload_module = .{ .name = name } };
        },
        .list_modules => .list_modules,
        .clone_unit => blk: {
            const kind_hint = try d.int(u8);
            const restart_hint = try d.int(u8);
            const slen = try d.int(u16);
            const src = try d.take(slen);
            if (!auth.validSubject(src)) return error.InvalidArgument;
            const nlen = try d.int(u16);
            const dst = try d.take(nlen);
            if (!auth.validSubject(dst)) return error.InvalidArgument;
            break :blk .{ .clone_unit = .{
                .kind_hint = kind_hint,
                .restart_hint = restart_hint,
                .source_name = src,
                .new_name = dst,
            } };
        },
    };
    try d.finish();
    return req;
}

pub fn encodeServiceInfo(e: *wire.Encoder, info: ServiceInfo) wire.Encoder.Error!void {
    try e.int(u64, info.id);
    try e.int(u8, @intFromEnum(info.kind));
    try e.int(u8, @intFromEnum(info.state));
    try e.int(u8, @intFromEnum(info.restart_policy));
    try e.int(i32, info.exit_code);
    try e.int(u32, info.goroutines);
    try e.int(u32, info.restarts);
    try e.int(u64, info.instructions);
    try e.int(u64, info.peak_mem_bytes);
    try e.int(u16, @intCast(info.name.len));
    try e.bytes(info.name);
    try e.int(u16, @intCast(info.module_path.len));
    try e.bytes(info.module_path);
}

pub fn decodeServiceInfo(d: *wire.Decoder) DecodeError!ServiceInfo {
    const id = try d.int(u64);
    const kind = std.enums.fromInt(ServiceKind, try d.int(u8)) orelse return error.Malformed;
    const state = std.enums.fromInt(ServiceState, try d.int(u8)) orelse return error.Malformed;
    const restart_policy = std.enums.fromInt(RestartPolicy, try d.int(u8)) orelse return error.Malformed;
    const exit_code = try d.int(i32);
    const goroutines = try d.int(u32);
    const restarts = try d.int(u32);
    const instructions = try d.int(u64);
    const peak_mem_bytes = try d.int(u64);
    const nlen = try d.int(u16);
    const name = try d.take(nlen);
    const mlen = try d.int(u16);
    const mod_path = try d.take(mlen);
    return .{
        .id = id,
        .kind = kind,
        .state = state,
        .restart_policy = restart_policy,
        .exit_code = exit_code,
        .goroutines = goroutines,
        .restarts = restarts,
        .instructions = instructions,
        .peak_mem_bytes = peak_mem_bytes,
        .name = name,
        .module_path = mod_path,
    };
}

pub fn encodeResult(res: Result, out: []u8) wire.Encoder.Error![]u8 {
    var e: wire.Encoder = .{ .buf = out };
    switch (res) {
        .spawn => |id| try e.int(u64, id),
        .list => |l| {
            try e.int(u16, l.count);
            try e.bytes(l.raw_entries);
        },
        .info => |info| try encodeServiceInfo(&e, info),
        .wait => |w| {
            try e.int(u8, @intFromEnum(w.state));
            try e.int(i32, w.exit_code);
            try e.int(u64, w.instructions);
            try e.int(u32, w.goroutines);
        },
        .stop => {},
        .logs => |lg| {
            try e.int(u32, lg.total_len);
            try e.int(u32, @intCast(lg.data.len));
            try e.bytes(lg.data);
        },
        .restart => {},
        .register => |txt| {
            try e.int(u32, @intCast(txt.len));
            try e.bytes(txt);
        },
        .inspect => |txt| {
            try e.int(u32, @intCast(txt.len));
            try e.bytes(txt);
        },
        .bind => |txt| {
            try e.int(u32, @intCast(txt.len));
            try e.bytes(txt);
        },
        .unbind => {},
        .providers => |txt| {
            try e.int(u32, @intCast(txt.len));
            try e.bytes(txt);
        },
        .create_volume => {},
        .set_default => {},
        .start_unit => |id| try e.int(u64, id),
        .load_module => |txt| {
            try e.int(u32, @intCast(txt.len));
            try e.bytes(txt);
        },
        .unload_module => {},
        .list_modules => |txt| {
            try e.int(u32, @intCast(txt.len));
            try e.bytes(txt);
        },
        .clone_unit => |txt| {
            try e.int(u32, @intCast(txt.len));
            try e.bytes(txt);
        },
    }
    return e.written();
}

pub fn decodeResult(op: Opcode, payload: []const u8) DecodeError!Result {
    var d: wire.Decoder = .{ .bytes = payload };
    const res: Result = switch (op) {
        .spawn => .{ .spawn = try d.int(u64) },
        .list => blk: {
            const count = try d.int(u16);
            const start_pos = d.pos;
            var i: u16 = 0;
            while (i < count) : (i += 1) {
                _ = try decodeServiceInfo(&d);
            }
            break :blk .{ .list = .{ .count = count, .raw_entries = d.bytes[start_pos..d.pos] } };
        },
        .info => .{ .info = try decodeServiceInfo(&d) },
        .wait => blk: {
            const state = std.enums.fromInt(ServiceState, try d.int(u8)) orelse return error.Malformed;
            const exit_code = try d.int(i32);
            const instructions = try d.int(u64);
            const goroutines = try d.int(u32);
            break :blk .{ .wait = .{
                .state = state,
                .exit_code = exit_code,
                .instructions = instructions,
                .goroutines = goroutines,
            } };
        },
        .stop => .stop,
        .logs => blk: {
            const total_len = try d.int(u32);
            const dlen = try d.int(u32);
            if (dlen > max_logs_chunk) return error.Malformed;
            const data = try d.take(dlen);
            break :blk .{ .logs = .{ .total_len = total_len, .data = data } };
        },
        .restart => .restart,
        .register => blk: {
            const n = try d.int(u32);
            if (n > max_logs_chunk) return error.Malformed;
            break :blk .{ .register = try d.take(n) };
        },
        .inspect => blk: {
            const n = try d.int(u32);
            if (n > max_logs_chunk) return error.Malformed;
            break :blk .{ .inspect = try d.take(n) };
        },
        .bind => blk: {
            const n = try d.int(u32);
            if (n > max_logs_chunk) return error.Malformed;
            break :blk .{ .bind = try d.take(n) };
        },
        .unbind => .unbind,
        .providers => blk: {
            const n = try d.int(u32);
            if (n > max_logs_chunk) return error.Malformed;
            break :blk .{ .providers = try d.take(n) };
        },
        .create_volume => .create_volume,
        .set_default => .set_default,
        .start_unit => .{ .start_unit = try d.int(u64) },
        .load_module => blk: {
            const n = try d.int(u32);
            if (n > max_logs_chunk) return error.Malformed;
            break :blk .{ .load_module = try d.take(n) };
        },
        .unload_module => .unload_module,
        .list_modules => blk: {
            const n = try d.int(u32);
            if (n > max_logs_chunk) return error.Malformed;
            break :blk .{ .list_modules = try d.take(n) };
        },
        .clone_unit => blk: {
            const n = try d.int(u32);
            if (n > max_logs_chunk) return error.Malformed;
            break :blk .{ .clone_unit = try d.take(n) };
        },
    };
    try d.finish();
    return res;
}
