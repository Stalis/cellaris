# Cellaris UNI v1 & Sandboxed Wasm HTTP/1.1 Web Server

## 1. Unified Networking Interface (UNI v1, `InterfaceId.uni = 4`)

UNI v1 exposes TCP listening and streaming strictly as asynchronous Cellaris protocol messages (`src/protocols/uni/v1.zig`), backed by an async host network service (`src/services/netd/netd.zig`):

| Opcode | Name | Request | Completion |
|---|---|---|---|
| `1` | `LISTEN` | `host \| port` (`0` = ephemeral) | `listener_handle \| bound_port` |
| `2` | `ACCEPT` | `listener_handle` | `conn_handle \| peer_addr` |
| `3` | `RECV` | `conn_handle \| max_len` | `eof \| data` |
| `4` | `SEND` | `conn_handle \| data` | `bytes_sent` |
| `5` | `CLOSE` | `handle` | `(empty)` |

### Authorization & Sandboxing
- `LISTEN` enforces the session's verified `auth.Principal`:
  - `scope = "tcp:127.0.0.1:8080"` — allows binding **only** `127.0.0.1:8080`.
  - `scope = "tcp:127.0.0.1:"` — allows binding any port on `127.0.0.1`.
  - `scope = "*"` — unrestricted (admin).
  - Any other host/port or read-only token is rejected with `PermissionDenied`.
- `ACCEPT`, `RECV`, and `SEND` run asynchronously on an `Io.Group` inside `NetService`, so idle TCP connections never block the guest goroutine scheduler.

## 2. Full-Stack Wasm HTTP/1.1 Server (`http-server.wasm`)

`src/guest/apps/http_server.zig` runs **entirely inside the Wasm sandbox** with zero POSIX/WASI access, combining all four Cellaris interfaces:
- **UCI v1**: reads scoped config (`webapp.host`, `webapp.port`, `webapp.title`, `webapp.max_requests`).
- **UFSI v1**: serves static files (`/index.html`, `/<file>`) from RAMFS.
- **UNI v1**: listens on TCP and exchanges HTTP/1.1 frames.
- **UTI v1**: spawns a dedicated Go-style goroutine (`go handleConn(conn)`) for every incoming HTTP connection, with slot recycling and `--unlimited-fuel` support for long-lived execution.

### Running Locally & Testing with `curl`

```sh
zig build
./zig-out/bin/cellaris-exec ./zig-out/bin/http-server.wasm \
  --net-scope tcp:127.0.0.1:8080 \
  --in-memory-ramfs \
  --in-memory-kv \
  --subject webapp \
  --seed-kv webapp.port=8080 \
  --seed-kv "webapp.title=Cellaris Wasm Server" \
  --unlimited-fuel
```

In another terminal:
```sh
curl -i http://127.0.0.1:8080/
curl -i http://127.0.0.1:8080/api/info
curl -i http://127.0.0.1:8080/health
```

## 3. TypeScript / AssemblyScript HTTP/1.1 Server (`guests/ts/`)

The exact same Cellaris HTTP server is also implemented in **AssemblyScript** (`guests/ts/assembly/http_server.ts` + `guests/ts/assembly/cellaris.ts`), proving language independence of the Cellaris Wasm ABI:
- Compiles via **Bun** (`bun run --cwd guests/ts build`) to a freestanding `.wasm` binary with **strictly `"cellaris"` imports only** (`--use abort=assembly/cellaris/cellarisAbort`, zero WASI, zero `env`) and embeds `guests/ts/manifest.toml` into Wasm Custom Section `"cellaris.manifest"` via `guests/ts/embed-manifest.mjs` (so `svc inspect /ts-http-server.wasm`, `svc register`, and `svc clone` work out of the box).
- Uses a Go-style UTI channel (`gPoolCh`) as a bounded semaphore over 8 pre-allocated 16 KiB per-goroutine arenas so concurrent goroutines perform zero heap allocations and never race on the stub allocator.

```sh
bun install --cwd guests/ts
bun run --cwd guests/ts build

./zig-out/bin/cellaris-exec ./guests/ts/build/ts-http-server.wasm \
  --net-scope tcp:127.0.0.1:8080 \
  --in-memory-ramfs \
  --in-memory-kv \
  --subject tsweb \
  --seed-kv tsweb.port=8080 \
  --seed-kv "tsweb.title=Cellaris TypeScript Server" \
  --unlimited-fuel
```
