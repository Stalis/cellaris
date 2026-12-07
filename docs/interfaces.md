# Cellaris Interface Specifications — UFSI v1

## 1. Overview

**UFSI** (Unified FileSystem Interface) is the filesystem protocol of Cellaris:
- Interface ID: `1`
- Protocol Version: `1`
- Max inline I/O chunk: `32,768` bytes (32 KiB)
- Max path length: `255` bytes
- Namespace: Flat paths (`/filename`, no interior slashes, no NUL bytes)

## 2. Operations and Payloads

### 2.1 OPEN (Opcode = 1)

**Request Payload:**
```
+---------------+---------------+--------------------+------------------+
| mode (u8)     | flags (u8)    | path_len (u16)     | path bytes (N)   |
+---------------+---------------+--------------------+------------------+
```
- `mode`: `1 = read`, `2 = write`, `3 = read_write`
- `flags`: bit 0 = `create`, bit 1 = `truncate`, bits 2..7 = reserved (must be 0)

**Completion Payload:**
```
+-----------------------------------------------------------------------+
| FileHandle (u64)                                                      |
+-----------------------------------------------------------------------+
```
`FileHandle` is opaque. Value `0` is invalid. Encodes `(generation << 16) | slot_index`.

---

### 2.2 READ (Opcode = 2)

**Request Payload:**
```
+---------------------------------------+-------------------+-----------+
| handle (u64)                          | offset (u64)      | len (u32) |
+---------------------------------------+-------------------+-----------+
```
`len` must be `<= 32768`.

**Completion Payload:**
```
+---------------+---------------+-------------------+-------------------+
| eof (u8)      | data_ref_kind | data_len (u32)    | data bytes ...    |
+---------------+---------------+-------------------+-------------------+
```
- `eof`: `1` if the file has ended at or before `offset + data_len`, else `0`.
- `data_ref_kind`: `0 = inline_bytes` in v1.

---

### 2.3 WRITE (Opcode = 3)

**Request Payload:**
```
+---------------------------------------+-------------------+-----------+
| handle (u64)                          | offset (u64)      | data_ref  |
+---------------------------------------+-------------------+-----------+
```
Where `data_ref` is `kind (u8) | len (u32) | bytes (N)`.

**Completion Payload:**
```
+-----------------------------------------------------------------------+
| bytes_written (u32)                                                   |
+-----------------------------------------------------------------------+
```

---

### 2.4 CLOSE (Opcode = 4)

**Request Payload:**
```
+-----------------------------------------------------------------------+
| handle (u64)                                                          |
+-----------------------------------------------------------------------+
```

**Completion Payload:**
Empty (0 bytes).

---

### 2.5 STAT (Opcode = 5)

**Request Payload:**
```
+---------------------------------------+-------------------------------+
| path_len (u16)                        | path bytes (N)                |
+---------------------------------------+-------------------------------+
```

**Completion Payload:**
```
+---------------+---------------+---------------------------------------+
| exists (u8)   | kind (u8)     | size (u64)                            |
+---------------+---------------+---------------------------------------+
```
- `exists`: `1` if file exists, `0` if not (missing files return exists=0, not an error).
- `kind`: `0 = none`, `1 = regular`.

---

### 2.6 LIST (Opcode = 6)

**Request Payload:**
```
+---------------------------------------+-------------------------------+
| prefix_len (u16)                      | prefix bytes (N)              |
+---------------------------------------+-------------------------------+
```
`prefix` may be empty (`""`), `"/"`, or a flat path prefix (e.g. `"/app"`).

**Completion Payload:**
```
+---------------+-------------------------------------------------------+
| count (u16)   | entries[count]: kind (u8) | size (u64) | path_len (u16) | path |
+---------------+-------------------------------------------------------+
```
Entries are sorted lexicographically by `path` (up to `256` entries).

---

### 2.7 REMOVE (Opcode = 7)

**Request Payload:**
```
+---------------------------------------+-------------------------------+
| path_len (u16)                        | path bytes (N)                |
+---------------------------------------+-------------------------------+
```

**Completion Payload:**
Empty (0 bytes). Unlinks the file from the namespace; any open handles remain valid until closed.

---

### 2.8 RENAME (Opcode = 8)

**Request Payload:**
```
+-------------------+-------------------+-------------------+-------------------+
| old_path_len(u16) | old_path bytes    | new_path_len(u16) | new_path bytes    |
+-------------------+-------------------+-------------------+-------------------+
```

**Completion Payload:**
Empty (0 bytes). Atomically renames `old_path` to `new_path`, replacing `new_path` if it already exists.

---

## 3. Extensibility Model & Related Interfaces

`UFSI v1` (`InterfaceId = 1`) shares the Layer A `CLRS` envelope with the rest of the Cellaris protocol family:
- `auth (0)`: Core HMAC-SHA256 session authentication handshake ([auth-and-uci.md](auth-and-uci.md))
- `uti (2)`: Unified Threading Interface — goroutines, channels, and `select` ([uti-goroutines.md](uti-goroutines.md))
- `umi (3)`: Unified Memory Interface *(reserved for future use)*
- `uni (4)`: Unified Networking Interface — async TCP sockets ([uni-web-server.md](uni-web-server.md))
- `uci (5)`: Unified Configuration Interface — scoped KV store ([auth-and-uci.md](auth-and-uci.md))
- `upi (6)`: Unified Process & Service Interface — kernel service manager ([kernel-upi.md](kernel-upi.md))
- `uconi (7)`: Unified Console Interface — terminal I/O capability ([kernel-upi.md](kernel-upi.md))
- `usvc (8)`: Unified Service Provider Interface — user-space Wasm provider server port ([kernel-upi.md](kernel-upi.md))

Non-inline `DataRefKind` values remain reserved for future zero-copy transfers without changing framing or opcodes:
- `data_ref_kind = 1`: Shared memory region descriptor
- `data_ref_kind = 2`: Kernel memory object capability
- `data_ref_kind = 3`: Remote stream descriptor
