# Cellaris Prototype Limitations and Future Roadmap

## Implemented in this Prototype

1. **Protocol Envelope and Framing**: Fixed 40-byte little-endian header with magic, versioning, category, endpoint routing, and bounded payloads up to 64 KiB.
2. **Asynchronous Messaging Runtime**: Dedicated reader task per connection, bounded pending tables, futex-backed condition variable dispatch, non-blocking submission, `poll()`, `wait()`, and completion-order `waitAny()`.
3. **Bounded Backpressure**: Server bounded job queue; rejects incoming requests with immediate `busy` FAILURE without queueing or executing.
4. **Unified Transports**: Unix domain sockets (local IPC) and TCP (remote transport) reusing the exact same envelope, frames, client API, and server runtime.
5. **UFSI v1 Protocol**: OPEN, READ, WRITE, CLOSE, STAT with explicit little-endian codecs and canonical validations.
6. **RAMFS Service**: Multi-client in-memory filesystem with per-file `Io.RwLock` synchronization, per-session descriptor tables, generation counters, and byte-budget accounting.
7. **Client Streaming & Whole-File Helpers**: Pipelined bounded-window `ReadStream` and bounded asynchronous `readFile()`.
8. **Multi-Process Demos & Tests**: Separate daemon and client processes, out-of-order execution, and graceful disconnect handling on service termination.

## Known Limitations of the MVP

### 1. Security and Transport Encryption
- **No authentication or encryption**: Communication over TCP is unencrypted plain binary framing.
- **Untrusted networks**: The prototype is suitable only for local machine communication and private testbeds. Production deployment across physical networks will require TLS 1.3 or WireGuard encapsulation.
- Default binding is `127.0.0.1` for safety.

### 2. Capabilities and Resource Descriptors
- Descriptors (`FileHandle`) are currently local logical indices with generation counters, scoped to a single connection's session.
- No cross-machine capability delegation: handles cannot be forwarded to a third endpoint and dereferenced.
- When ported to a microkernel, these opaque descriptors will wrap kernel-enforced capability handles (`cap_t`).

### 3. Distributed Consistency and Fault Tolerance
- **No consensus or clustering**: No Raft, Paxos, or replication.
- **No distributed transactions**: Operations are single-provider requests.
- **No persistent message queues or retries**: Disconnections during an operation result in `outcome_unknown`. The client deliberately does NOT perform automatic retries on non-idempotent operations (WRITE).
- Filesystem data is ephemeral (RAMFS); process restarts wipe all state.

### 4. Interface Scope
- Only **UFSI v1** is implemented. UTI, UMI, and UNI are reserved interface numbers in the envelope but not implemented.
- Filesystem namespace is flat (`/filename`). Subdirectories and hierarchical traversal are deferred.
- Only inline data references (`inline_bytes`) are implemented; shared-memory and kernel memory object transfers are reserved enum values.
