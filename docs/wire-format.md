# Cellaris Binary Wire Format Specification

## 1. Frame Structure

Every Cellaris message frame consists of a fixed **40-byte header** followed by an optional payload. All multi-byte integers are encoded in **little-endian** byte order.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Magic "CLRS"                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Version (1)  | Category (u8) |        Interface ID (u16)     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Interface Version (u16)     |           Opcode (u16)        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                   Operation ID (u64 correlation)              +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                   Source Endpoint ID (u64)                    +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                 Destination Endpoint ID (u64)                 +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Payload Length (u32)                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Payload Bytes ...                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

## 2. Field Definitions

| Offset | Length | Name | Type | Description |
|---|---|---|---|---|
| 0 | 4 | Magic | `[4]u8` | Fixed ASCII string `"CLRS"`. Reject if mismatch. |
| 4 | 1 | Version | `u8` | Core protocol version; must equal `1`. |
| 5 | 1 | Category | `u8` | Message semantic category (see below). |
| 6 | 2 | Interface | `u16` | Interface identifier (`0=auth`, `1=ufsi`, `2=uti`, `3=umi`, `4=uni`, `5=uci`, `6=upi`, `7=uconi`, `8=usvc`). |
| 8 | 2 | Interface Version | `u16` | Interface version (e.g. `1` for UFSI v1). |
| 10 | 2 | Opcode | `u16` | Operation within the interface. |
| 12 | 8 | Operation ID | `u64` | Correlation ID chosen by requester. Non-zero, except for `NOTIFICATION` where it must be `0`. |
| 20 | 8 | Source | `u64` | Logical endpoint ID of sender. |
| 28 | 8 | Destination | `u64` | Logical endpoint ID of receiver. |
| 36 | 4 | Payload Length | `u32` | Byte length of payload. Max `64 * 1024` (64 KiB). |

## 3. Categories

- `1 = REQUEST`: Client invokes an operation.
- `2 = ACCEPTED`: Server acknowledges receipt and enqueuing for worker execution.
- `3 = COMPLETION`: Server publishes the operation's successful result.
- `4 = FAILURE`: Operation failed or was rejected. Payload is a 2-byte little-endian `ErrorCode`.
- `5 = NOTIFICATION`: One-way event from server (e.g. `service_closing`). `operation_id = 0`.

## 4. Error Codes

Sent inside `FAILURE` payloads (`u16` little-endian):

```
 1 = malformed_message             16 = not_found
 2 = unsupported_version           17 = permission_denied
 3 = unknown_interface             18 = invalid_handle
 4 = unsupported_iface_version     19 = invalid_offset
 5 = unknown_operation             20 = unsupported_operation
 6 = unknown_endpoint              21 = resource_exhausted
 7 = busy (backpressure)           22 = internal_error
 8 = unavailable (stopping)        23 = invalid_argument
 9 = unauthenticated               24 = channel_closed
```

## 5. Security and Framing Rules

1. **No raw native pointers or slices** are ever transmitted.
2. **Payload length cap**: Any frame declaring `payload_len > 65536` is rejected immediately without reading or allocating payload bytes.
3. **Canonical encodings**: Trailing bytes in payloads are rejected by decoders.
4. **Transport independence**: Same frames on Unix domain sockets and TCP streams.
