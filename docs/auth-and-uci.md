# Cellaris Internal Authorization & UCI v1 (Unified Configuration Interface)

## 1. Internal Authorization Architecture

Cellaris implements **cryptographic, scope-bound internal authorization** at the protocol and runtime layers (`src/protocols/core/auth.zig`, `src/runtime/server.zig`, `src/runtime/client.zig`):

1. **Signed Capability Tokens (`auth.Token`)**:
   - Minted by the trusted host/kernel using a 32-byte cluster key and **HMAC-SHA256**.
   - Binds: `token_id`, `interface`, `interface_version`, `subject` (app ID), `scope` (namespace prefix, e.g. `"app_alpha."` or `"*"` for admin), `rights` (`read`, `write`, `delete`, `list`, `admin`), and optional `expires_at_ms`.
   - Verified in constant time (`std.crypto.timing_safe.eql`). Tampering with any field, using the wrong key, or presenting a token for another interface/version fails immediately.

2. **Core Session Handshake (`InterfaceId.auth = 0`, `Opcode.authenticate = 1`)**:
   - Handled directly by `server_rt.Server(Service)` on the connection reader task **before** subsequent requests on that stream are dispatched.
   - When `Server` runs with `require_auth = true`, any service operation sent before authentication is rejected pre-acceptance with `ErrorCode.unauthenticated (9)`.
   - On successful verification, the runtime attaches the verified `auth.Principal` to the connection and notifies the service via `onAuthenticated(&session, principal)`.

3. **Wasm Sandbox Enforcement**:
   - Sandboxed Wasm guests **never see the cluster secret or raw tokens**.
   - `cellaris-exec` (or the kernel) mints a scoped token on launch, authenticates the capability connection on the guest's behalf, and hands the guest only an opaque `CapId`.
   - Because `cellaris.submit` hardcodes `interface = cap.interface` (`.uci`), a guest cannot even emit an `InterfaceId.auth` frame to attempt privilege escalation.

## 2. UCI v1 — Unified Configuration Interface (`InterfaceId.uci = 5`)

Key-value configuration protocol backed by `src/services/kvconfig/kvconfig.zig` (`KvConfig`):

| Opcode | Name | Request | Completion | Required Right & Scope Check |
|---|---|---|---|---|
| `1` | `GET` | `key` | `exists u8 \| val_len u32 \| value` | `read` + `allowsKey(key)` |
| `2` | `SET` | `key \| val_len u32 \| value` | `(empty)` | `write` + `allowsKey(key)` |
| `3` | `DELETE` | `key` | `existed u8` | `delete` + `allowsKey(key)` |
| `4` | `LIST` | `prefix` | `count u16 \| [key_len u16 \| key]...` | `list` + `allowsPrefix(prefix)` |
| `5` | `WHOAMI` | `(empty)` | `rights u16 \| subject \| scope` | Authenticated session |

Key syntax (`uci.validKey`): dot-separated identifiers (`[a-zA-Z0-9_-]+`, max 128 bytes), e.g. `app_alpha.ui.theme`. Values up to 16 KiB.

## 3. Running the Demo

In-memory SIP mode (zero sockets):
```sh
zig build
./zig-out/bin/cellaris-exec ./zig-out/bin/uci-app.wasm --in-memory-kv --subject app_alpha
```

Multi-process over TCP with `config-server`:
```sh
./zig-out/bin/config-server --listen tcp:127.0.0.1:7272#2 --auth-secret my-secret --seed app_beta.secret=top-secret &
./zig-out/bin/cellaris-exec ./zig-out/bin/uci-app.wasm --cap uci=tcp:127.0.0.1:7272#2 --subject app_alpha --auth-secret my-secret
```
