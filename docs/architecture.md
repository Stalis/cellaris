# Cellaris Distributed Service Protocol Architecture

## 1. Overview and Core Philosophy

This prototype validates the foundational communication architecture for **Cellaris**, a **Distributed Service-Oriented Operating System**. In Cellaris, every system facility (filesystem, networking, memory management, scheduler, drivers) is a service exposed via an asynchronous, typed message interface addressed by logical endpoint IDs.

The prototype implements this architecture in userspace on top of macOS and Linux using **Zig 0.17.0 stable**, establishing:

1. **Strict interface-implementation separation**: Service protocols (such as UFSI v1) define only message schemas, operation lifecycles, and semantic errors. Services (such as RAMFS) implement those semantics without coupling to transports or sockets.
2. **Unified local and remote messaging**: Local Unix domain sockets and remote TCP sockets carry the identical binary envelope, operation state machine, and service contracts.
3. **Asynchronous by default**: Submission never blocks on operation execution. Correlation IDs match completions that arrive out-of-order across a pool of concurrent workers.
4. **Minimal kernel assumptions**: No reliance on specific microkernel primitives; all descriptors are opaque logical handles, making the design ready for a future microkernel IPC driver.

## 2. Architecture Layers

```
+-------------------------------------------------------------+
| Layer D: Services and Clients                               |
|   - RAMFS (in-memory filesystem)                            |
|   - UFSI Client (typed operations, ReadStream, readFile)     |
|   - Demos: ramfs-server daemon, ufsi-demo CLI               |
+-------------------------------------------------------------+
                              |
+-------------------------------------------------------------+
| Layer B: Service Runtime                                    |
|   - Client: pending table, reader task, completion condvar   |
|   - Server: accept task, connection reader, worker pool,    |
|             bounded request queue (backpressure)            |
+-------------------------------------------------------------+
                              |
+-------------------------------------------------------------+
| Layer A: Protocol Definitions                               |
|   - Core wire framing, 40-byte envelope, Category, ErrorCode|
|   - UFSI v1 request/result codecs, FileHandle, DataRefKind  |
+-------------------------------------------------------------+
                              |
+-------------------------------------------------------------+
| Layer C: Transport Backends                                 |
|   - Local: Unix domain socket (no network loopback)         |
|   - Remote: TCP stream (TCP_NODELAY, port discovery)        |
+-------------------------------------------------------------+
```

### Layer A: Protocol Definitions (`src/protocols/`)
- `core/wire.zig`: 40-byte fixed header, envelope serialization/deserialization, little-endian bounds-checked `Decoder`/`Encoder`, canonical frame reader/writer, error model, notification codes.
- `ufsi/v1.zig`: Unified FileSystem Interface v1 operations (OPEN, READ, WRITE, CLOSE, STAT), opaque `FileHandle`, `DataRefKind` abstraction, `validPath` rules, and the `dispatch()` glue that routes decoded requests to filesystem implementations.

### Layer B: Service Runtime (`src/runtime/`)
- `client.zig`: Connection manager, correlation table (`Slot`), non-blocking `submit()`, `poll()`, blocking `wait()` with deadline, `waitAny()` for out-of-order consumption, local states (`pending_submission`, `submitted`, `accepted`, `completed`, `failed`, `cancelled`, `outcome_unknown`), connection teardown.
- `server.zig`: Compile-time polymorphic `Server(Service)` hosting a worker pool over an `Io.Queue(Job)`. Validates headers pre-acceptance, returns immediate `busy` backpressure when the queue saturates, holds write locks across enqueue + ACCEPTED to guarantee wire ordering, and manages refcounted per-connection sessions.

### Layer C: Transport Backends (`src/transports/`)
- `local/local.zig`: Unix domain socket client/listener, automatic stale socket unlinking.
- `tcp/tcp.zig`: TCP socket client/listener with `TCP_NODELAY` set to avoid Nagle delays on small flushed frames.
- `transport.zig`: `Address` tagged union, unified `connect()` and `listen()` returning `std.Io.net.Stream` / `std.Io.net.Server`, and URI parsing (`unix:<path>#<id>`, `tcp:<host>:<port>#<id>`).

### Layer D: Services and Clients (`src/services/`, `src/clients/`, `src/demos/`)
- `services/ramfs/ramfs.zig`: Flat in-memory filesystem with per-file `Io.RwLock` for atomic reads/writes, per-session descriptor tables, generation counters on handles, and byte-budget accounting.
- `clients/ufsi/client.zig`: High-level UFSI client exposing `openAsync`/`open`, `readChunk`, `writeChunk`, `closeHandle`, `stat`, bounded pipelined `ReadStream`, and whole-file `readFile`.
- `demos/ramfs_server.zig`: Standalone daemon binary with configurable listen URI, worker count, and fault-injection delays. Prints `READY <uri>` to stdout.
- `demos/ufsi_demo.zig`: Multi-mode client demonstration (Local, Remote, Concurrent, All).
