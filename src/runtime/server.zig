//! Layer B — server-side service runtime (interface-agnostic).
//!
//! Concurrency model:
//! * One accept task listens on the transport.
//! * One reader task per connection (`Io.concurrent`) decodes incoming frames,
//!   validates headers, and enqueues jobs into a bounded shared queue.
//! * A fixed pool of worker tasks (`workers` count) pulls jobs and runs the
//!   service handler. Never one OS thread per outstanding request.
//! * Out-of-order execution is native: any worker can finish any job.
//! * Bounded backpressure: when the queue is full, the reader immediately
//!   replies with a FAILURE(busy) frame without queueing or executing.
//!   Accepted requests are never silently discarded.
//!
//! Compile-time polymorphism: `Service` is a type providing:
//!   const interface: wire.InterfaceId;
//!   const interface_version: u16;
//!   type Session;
//!   fn initSession(*Service, *Session) void;
//!   fn deinitSession(*Service, *Session) void;
//!   fn handle(*Service, *Session, opcode: u16, payload: []const u8, out: []u8)
//!       union(enum) { completion: []u8, failure: wire.ErrorCode };
const std = @import("std");
const Io = std.Io;
const net = Io.net;
const wire = @import("../protocols/core/wire.zig");
const auth = @import("../protocols/core/auth.zig");
const transport = @import("../transports/transport.zig");
const log = std.log.scoped(.cellaris_server);

pub const Options = struct {
    workers: u16 = 4,
    /// Capacity of the pending request queue across all connections.
    queue_capacity: u16 = 128,
    max_connections: u16 = 64,
    /// Test hook: delays worker execution without sleeping on readers.
    injected_delay: Io.Duration = .zero,
    /// Optional shared HMAC key for verifying internal capability tokens (`InterfaceId.auth`).
    auth_key: ?[auth.key_len]u8 = null,
    /// When true, rejects service operations with `unauthenticated` until the
    /// session authenticates with a valid capability token for this interface.
    require_auth: bool = false,
};

pub fn Server(comptime Service: type) type {
    comptime {
        _ = Service.interface;
        _ = Service.interface_version;
        _ = Service.Session;
    }

    return struct {
        const Self = @This();

        pub const DispatchResult = wire.DispatchResult;

        const Job = struct {
            conn: *Conn,
            operation_id: wire.OperationId,
            source: wire.EndpointId,
            opcode: u16,
            payload: []u8,
        };

        const Conn = struct {
            server: *Self,
            stream: net.Stream,
            session: Service.Session = undefined,
            principal: ?auth.Principal = null,
            refcount: std.atomic.Value(u32) = .init(1),
            peer: wire.EndpointId = 0,
            write_mutex: Io.Mutex = .init,
            writer: net.Stream.Writer = undefined,
            write_buf: [4096]u8 = undefined,
            write_failed: bool = false,
        };

        gpa: std.mem.Allocator,
        io: Io,
        service: *Service,
        endpoint_id: wire.EndpointId,
        server: net.Server,
        bound_address: transport.Address,
        options: Options,

        queue_buffer: []Job,
        queue: Io.Queue(Job),
        stopping: std.atomic.Value(bool) = .init(false),
        active_conns: std.atomic.Value(u32) = .init(0),

        worker_group: Io.Group = .init,
        conn_group: Io.Group = .init,
        accept_future: Io.Future(void) = undefined,

        pub fn init(
            gpa: std.mem.Allocator,
            io: Io,
            service: *Service,
            endpoint: transport.Endpoint,
            options: Options,
        ) !*Self {
            std.debug.assert(options.workers > 0);
            std.debug.assert(options.queue_capacity > 0);
            std.debug.assert(!options.require_auth or options.auth_key != null);
            const qbuf = try gpa.alloc(Job, options.queue_capacity);
            errdefer gpa.free(qbuf);

            var listener = try endpoint.address.listen(io);
            errdefer listener.deinit(io);

            const bound: transport.Address = switch (endpoint.address) {
                .unix => endpoint.address,
                .tcp => .{ .tcp = listener.socket.address },
            };

            const self = try gpa.create(Self);
            self.* = .{
                .gpa = gpa,
                .io = io,
                .service = service,
                .endpoint_id = endpoint.id,
                .server = listener,
                .bound_address = bound,
                .options = options,
                .queue_buffer = qbuf,
                .queue = Io.Queue(Job).init(qbuf),
            };
            return self;
        }

        pub fn boundAddress(self: *const Self) transport.Address {
            return self.bound_address;
        }

        /// Starts workers and the accept loop. Does not block.
        pub fn start(self: *Self) !void {
            const io = self.io;
            var i: usize = 0;
            while (i < self.options.workers) : (i += 1) {
                try self.worker_group.concurrent(io, workerLoop, .{self});
            }
            self.accept_future = try io.concurrent(acceptLoop, .{self});
            log.info("service ep={x} listening on {f} ({d} workers, queue={d})", .{
                self.endpoint_id, self.bound_address, self.options.workers, self.options.queue_capacity,
            });
        }

        /// Graceful shutdown:
        /// 1. Stops accepting new connections.
        /// 2. Closes the request queue so unaccepted requests fail immediately.
        /// 3. Awaits all workers so accepted jobs run to completion and reply.
        /// 4. Notifies connected peers and tears down streams.
        pub fn stop(self: *Self) void {
            const io = self.io;
            self.stopping.store(true, .release);
            self.accept_future.cancel(io);
            self.server.deinit(io);

            self.queue.close(io);
            self.worker_group.await(io) catch {};
            self.conn_group.cancel(io);
        }

        pub fn deinit(self: *Self) void {
            if (self.bound_address == .unix) {
                transport.local.unlink(self.io, self.bound_address.unix);
            }
            self.gpa.free(self.queue_buffer);
            self.gpa.destroy(self);
        }

        fn acceptLoop(self: *Self) void {
            const io = self.io;
            while (!self.stopping.load(.acquire)) {
                const stream = self.server.accept(io) catch |err| {
                    if (self.stopping.load(.acquire)) break;
                    switch (err) {
                        error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded => {
                            Io.sleep(io, Io.Duration.fromMilliseconds(50), .awake) catch {};
                            continue;
                        },
                        else => {
                            log.warn("accept failed: {t}", .{err});
                            break;
                        },
                    }
                };
                if (self.active_conns.load(.acquire) >= self.options.max_connections) {
                    log.warn("rejecting connection: max_connections={d} reached", .{self.options.max_connections});
                    stream.close(io);
                    continue;
                }
                const conn = self.gpa.create(Conn) catch {
                    stream.close(io);
                    continue;
                };
                conn.* = .{ .server = self, .stream = stream };
                conn.writer = stream.writer(io, &conn.write_buf);
                self.service.initSession(&conn.session);
                _ = self.active_conns.fetchAdd(1, .monotonic);

                self.conn_group.concurrent(io, connLoop, .{ self, conn }) catch {
                    _ = self.active_conns.fetchSub(1, .monotonic);
                    self.service.deinitSession(&conn.session);
                    stream.close(io);
                    self.gpa.destroy(conn);
                };
            }
        }

        fn connLoop(self: *Self, conn: *Conn) void {
            const io = self.io;
            var read_buf: [16 * 1024]u8 = undefined;
            var payload_buf: [wire.max_payload_len]u8 = undefined;
            var r = conn.stream.reader(io, &read_buf);

            while (!self.stopping.load(.acquire)) {
                const frame = wire.readFrame(&r.interface, &payload_buf) catch |err| {
                    if (err != error.EndOfStream and !self.stopping.load(.acquire)) {
                        log.warn("conn read error: {t}", .{err});
                    }
                    break;
                };
                self.handleFrame(conn, frame);
            }

            if (self.stopping.load(.acquire) and conn.peer != 0) {
                // Graceful close: notify connected client.
                const notif_hdr: wire.Header = .{
                    .category = .notification,
                    .interface = Service.interface,
                    .interface_version = Service.interface_version,
                    .opcode = 0,
                    .operation_id = 0,
                    .source = self.endpoint_id,
                    .destination = conn.peer,
                    .payload_len = 2,
                };
                const notif_bytes = wire.encodeNotification(.service_closing);
                conn.write_mutex.lockUncancelable(io);
                _ = wire.writeFrame(&conn.writer.interface, notif_hdr, &notif_bytes) catch {};
                conn.write_mutex.unlock(io);
            }

            conn.stream.shutdown(io, .recv) catch {};
            self.releaseConn(conn);
        }

        fn handleFrame(self: *Self, conn: *Conn, frame: wire.Frame) void {
            const io = self.io;
            const h = frame.header;
            if (h.category != .request) {
                log.warn("dropping non-REQUEST category={t} from ep={x}", .{ h.category, h.source });
                return;
            }
            conn.peer = h.source;

            // Core session authentication handshake (inline for strict ordering
            // before any subsequent pipelined service requests on this stream).
            if (h.interface == .auth) {
                self.handleAuthFrame(conn, frame);
                return;
            }

            // Reject before acceptance if the envelope cannot be dispatched.
            const reject_code: ?wire.ErrorCode = if (h.destination != self.endpoint_id)
                .unknown_endpoint
            else if (h.interface != Service.interface)
                .unknown_interface
            else if (h.interface_version != Service.interface_version)
                .unsupported_interface_version
            else if (self.options.require_auth and conn.principal == null)
                .unauthenticated
            else
                null;

            if (reject_code) |code| {
                const fail_bytes = wire.encodeFailure(code);
                conn.write_mutex.lockUncancelable(io);
                defer conn.write_mutex.unlock(io);
                self.writeReply(conn, h, .failure, &fail_bytes);
                log.info("REJECT    op={x} ep={x}->{x} code={d}", .{ h.operation_id, h.source, self.endpoint_id, @intFromEnum(code) });
                return;
            }

            // Copy payload for the queue. Untrusted lengths are already bounded
            // by max_payload_len; bounded further by queue_capacity.
            const payload_copy = self.gpa.dupe(u8, frame.payload) catch {
                const fail_bytes = wire.encodeFailure(.resource_exhausted);
                conn.write_mutex.lockUncancelable(io);
                defer conn.write_mutex.unlock(io);
                self.writeReply(conn, h, .failure, &fail_bytes);
                return;
            };

            const job: Job = .{
                .conn = conn,
                .operation_id = h.operation_id,
                .source = h.source,
                .opcode = h.opcode,
                .payload = payload_copy,
            };

            _ = conn.refcount.fetchAdd(1, .monotonic);

            // Hold write_mutex while queueing and sending ACCEPTED so a fast
            // worker cannot send COMPLETION ahead of ACCEPTED on the wire.
            conn.write_mutex.lockUncancelable(io);
            var enqueue_err: ?wire.ErrorCode = null;
            if (self.stopping.load(.acquire)) {
                enqueue_err = .unavailable;
            } else {
                const queued = self.queue.put(io, &.{job}, 0) catch 0;
                if (queued == 0) enqueue_err = .busy;
            }

            if (enqueue_err) |code| {
                const fail_bytes = wire.encodeFailure(code);
                self.writeReply(conn, h, .failure, &fail_bytes);
                conn.write_mutex.unlock(io);
                self.gpa.free(payload_copy);
                self.releaseConn(conn);
                log.info("BACKPRESS op={x} ep={x} code={d}", .{ h.operation_id, h.source, @intFromEnum(code) });
                return;
            }

            self.writeReply(conn, h, .accepted, &.{});
            conn.write_mutex.unlock(io);
            log.info("ACCEPTED  op={x} ep={x} opcode={d}", .{ h.operation_id, h.source, h.opcode });
        }

        fn handleAuthFrame(self: *Self, conn: *Conn, frame: wire.Frame) void {
            const io = self.io;
            const h = frame.header;
            const reject_code: ?wire.ErrorCode = if (h.destination != self.endpoint_id)
                .unknown_endpoint
            else if (h.interface_version != auth.version)
                .unsupported_interface_version
            else if (h.opcode != @intFromEnum(auth.Opcode.authenticate))
                .unknown_operation
            else if (self.options.auth_key == null)
                .unsupported_operation
            else
                null;

            if (reject_code) |code| {
                const fail_bytes = wire.encodeFailure(code);
                conn.write_mutex.lockUncancelable(io);
                defer conn.write_mutex.unlock(io);
                self.writeReply(conn, h, .failure, &fail_bytes);
                return;
            }

            const key = self.options.auth_key.?;
            const tok = auth.decodeToken(frame.payload) catch {
                const fail_bytes = wire.encodeFailure(.malformed_message);
                conn.write_mutex.lockUncancelable(io);
                defer conn.write_mutex.unlock(io);
                self.writeReply(conn, h, .failure, &fail_bytes);
                return;
            };

            const principal = auth.verifyToken(&key, &tok, Service.interface, Service.interface_version, 0) catch {
                const fail_bytes = wire.encodeFailure(.permission_denied);
                conn.write_mutex.lockUncancelable(io);
                defer conn.write_mutex.unlock(io);
                self.writeReply(conn, h, .failure, &fail_bytes);
                log.warn("AUTH_DENY op={x} ep={x} subject={s}", .{ h.operation_id, h.source, tok.subject() });
                return;
            };

            conn.principal = principal;
            if (@hasDecl(Service, "onAuthenticated")) {
                self.service.onAuthenticated(&conn.session, principal);
            }

            conn.write_mutex.lockUncancelable(io);
            self.writeReply(conn, h, .accepted, &.{});
            self.writeReply(conn, h, .completion, &.{});
            conn.write_mutex.unlock(io);
            log.info("AUTH_OK   op={x} ep={x} subject={s} scope={s}", .{
                h.operation_id, h.source, principal.subject(), principal.scope(),
            });
        }

        fn writeReply(self: *Self, conn: *Conn, req: wire.Header, category: wire.Category, payload: []const u8) void {
            if (conn.write_failed) return;
            const rep_hdr: wire.Header = .{
                .category = category,
                .interface = req.interface,
                .interface_version = req.interface_version,
                .opcode = req.opcode,
                .operation_id = req.operation_id,
                .source = self.endpoint_id,
                .destination = req.source,
                .payload_len = @intCast(payload.len),
            };
            wire.writeFrame(&conn.writer.interface, rep_hdr, payload) catch {
                conn.write_failed = true;
                conn.stream.shutdown(self.io, .both) catch {};
            };
        }

        fn workerLoop(self: *Self) void {
            const io = self.io;
            var out_buf: [wire.max_payload_len]u8 = undefined;

            while (true) {
                const job = self.queue.getOneUncancelable(io) catch break;
                defer {
                    self.gpa.free(job.payload);
                    self.releaseConn(job.conn);
                }

                if (self.options.injected_delay.nanoseconds > 0) {
                    Io.sleep(io, self.options.injected_delay, .awake) catch {};
                }

                const result: DispatchResult = self.service.handle(
                    &job.conn.session,
                    job.opcode,
                    job.payload,
                    &out_buf,
                );

                const req_pseudo_hdr: wire.Header = .{
                    .category = .request,
                    .interface = Service.interface,
                    .interface_version = Service.interface_version,
                    .opcode = job.opcode,
                    .operation_id = job.operation_id,
                    .source = job.source,
                    .destination = self.endpoint_id,
                    .payload_len = 0,
                };

                job.conn.write_mutex.lockUncancelable(io);
                switch (result) {
                    .completion => |c| {
                        self.writeReply(job.conn, req_pseudo_hdr, .completion, c);
                        log.info("COMPLETED op={x} ep={x} len={d}", .{ job.operation_id, job.source, c.len });
                    },
                    .failure => |code| {
                        const fail_bytes = wire.encodeFailure(code);
                        self.writeReply(job.conn, req_pseudo_hdr, .failure, &fail_bytes);
                        log.info("FAILED    op={x} ep={x} code={d}", .{ job.operation_id, job.source, @intFromEnum(code) });
                    },
                }
                job.conn.write_mutex.unlock(io);
            }
        }

        fn releaseConn(self: *Self, conn: *Conn) void {
            if (conn.refcount.fetchSub(1, .release) == 1) {
                _ = conn.refcount.load(.acquire);
                self.service.deinitSession(&conn.session);
                conn.stream.close(self.io);
                _ = self.active_conns.fetchSub(1, .monotonic);
                self.gpa.destroy(conn);
            }
        }
    };
}
