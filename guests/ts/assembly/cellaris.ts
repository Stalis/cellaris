// AssemblyScript (TypeScript -> Wasm) Cellaris Guest SDK.
//
// Imports STRICTLY from the `"cellaris"` host module (zero WASI, zero `env.abort`).
// All protocol helpers operate on caller-provided linear-memory scratch regions
// so concurrent UTI goroutines never race on the stub allocator.

@external("cellaris", "cap_count")
export declare function abi_cap_count(): i32;

@external("cellaris", "cap_info")
export declare function abi_cap_info(cap_id: i32, out_ptr: usize): i32;

@external("cellaris", "submit")
export declare function abi_submit(
  cap_id: i32,
  opcode: i32,
  req_ptr: usize,
  req_len: i32,
  out_op_id_ptr: usize
): i32;

@external("cellaris", "poll")
export declare function abi_poll(cap_id: i32, op_id: i64): i32;

@external("cellaris", "wait")
export declare function abi_wait(
  cap_id: i32,
  op_id: i64,
  timeout_ms: i64,
  out_buf_ptr: usize,
  out_buf_cap: i32,
  out_meta_ptr: usize
): i32;

@external("cellaris", "wait_any")
export declare function abi_wait_any(cap_id: i32, timeout_ms: i64, out_op_id_ptr: usize): i32;

@external("cellaris", "abandon")
export declare function abi_abandon(cap_id: i32, op_id: i64): i32;

@external("cellaris", "log")
export declare function abi_log(ptr: usize, len: i32): i32;

// Replaces AssemblyScript's default `env.abort` so zero forbidden imports exist.
export function cellarisAbort(
  _msg: usize,
  _file: usize,
  _line: u32,
  _col: u32
): void {
  const ptr = memory.data<u8>([65, 83, 32, 97, 98, 111, 114, 116, 33]); // "AS abort!"
  abi_log(ptr, 9);
  unreachable();
}

// Cellaris Interface IDs
export const IFACE_UFSI: u16 = 1;
export const IFACE_UTI: u16 = 2;
export const IFACE_UNI: u16 = 4;
export const IFACE_UCI: u16 = 5;

// UFSI v1 opcodes
export const UFSI_OPEN: i32 = 1;
export const UFSI_READ: i32 = 2;
export const UFSI_WRITE: i32 = 3;
export const UFSI_CLOSE: i32 = 4;
export const UFSI_STAT: i32 = 5;

// UTI v1 opcodes
export const UTI_SPAWN: i32 = 1;
export const UTI_YIELD: i32 = 2;
export const UTI_SLEEP: i32 = 3;
export const UTI_JOIN: i32 = 4;
export const UTI_SELF_ID: i32 = 5;
export const UTI_CHAN_CREATE: i32 = 6;
export const UTI_CHAN_SEND: i32 = 7;
export const UTI_CHAN_RECV: i32 = 8;
export const UTI_CHAN_CLOSE: i32 = 9;

// UNI v1 opcodes
export const UNI_LISTEN: i32 = 1;
export const UNI_ACCEPT: i32 = 2;
export const UNI_RECV: i32 = 3;
export const UNI_SEND: i32 = 4;
export const UNI_CLOSE: i32 = 5;

// UCI v1 opcodes
export const UCI_GET: i32 = 1;
export const UCI_SET: i32 = 2;
export const UCI_DELETE: i32 = 3;
export const UCI_LIST: i32 = 4;
export const UCI_WHOAMI: i32 = 5;

// ---------------------------------------------------------------------------
// Allocation-free UTF-8 / ASCII byte buffer utilities
// ---------------------------------------------------------------------------

export function writeAscii(dst: usize, s: string): i32 {
  const n = s.length;
  for (let i = 0; i < n; i++) {
    store<u8>(dst + <usize>i, <u8>s.charCodeAt(i));
  }
  return n;
}

export function writeU64Dec(dst: usize, val: u64): i32 {
  if (val == 0) {
    store<u8>(dst, 48); // '0'
    return 1;
  }
  let v = val;
  let len: i32 = 0;
  // Write reversed then flip in place
  while (v > 0) {
    const digit = <u8>(v % 10);
    store<u8>(dst + <usize>len, 48 + digit);
    v /= 10;
    len++;
  }
  let lo: i32 = 0;
  let hi: i32 = len - 1;
  while (lo < hi) {
    const a = load<u8>(dst + <usize>lo);
    const b = load<u8>(dst + <usize>hi);
    store<u8>(dst + <usize>lo, b);
    store<u8>(dst + <usize>hi, a);
    lo++;
    hi--;
  }
  return len;
}

export function parseU32Dec(ptr: usize, len: i32, fallback: u32): u32 {
  if (len <= 0) return fallback;
  let acc: u32 = 0;
  for (let i = 0; i < len; i++) {
    const c = load<u8>(ptr + <usize>i);
    if (c < 48 || c > 57) return fallback;
    acc = acc * 10 + <u32>(c - 48);
  }
  return acc;
}

export function bytesEqAscii(ptr: usize, len: i32, lit: string): bool {
  if (len != lit.length) return false;
  for (let i = 0; i < len; i++) {
    if (load<u8>(ptr + <usize>i) != <u8>lit.charCodeAt(i)) return false;
  }
  return true;
}

export function bytesEndsWithAscii(ptr: usize, len: i32, suffix: string): bool {
  const slen = suffix.length;
  if (len < slen) return false;
  const base = ptr + <usize>(len - slen);
  for (let i = 0; i < slen; i++) {
    if (load<u8>(base + <usize>i) != <u8>suffix.charCodeAt(i)) return false;
  }
  return true;
}

export function indexOfByte(ptr: usize, len: i32, byte: u8): i32 {
  for (let i = 0; i < len; i++) {
    if (load<u8>(ptr + <usize>i) == byte) return i;
  }
  return -1;
}

export function logBytes(ptr: usize, len: i32): void {
  abi_log(ptr, len);
}

export function logAscii(s: string, scratch: usize): void {
  const n = writeAscii(scratch, s);
  abi_log(scratch, n);
}

// ---------------------------------------------------------------------------
// Capability Discovery & Synchronous Submit+Wait Helper
// ---------------------------------------------------------------------------

export function findCapability(iface: u16, ver: u16, scratch: usize): i32 {
  const count = abi_cap_count();
  for (let id: i32 = 1; id <= count; id++) {
    if (abi_cap_info(id, scratch) == 0) {
      const capIface = load<u16>(scratch);
      const capVer = load<u16>(scratch + 2);
      if (capIface == iface && capVer == ver) return id;
    }
  }
  return 0;
}

// Scratch layout used by `callSync` (requires 8192 bytes at `scratch`):
//   [0 .. 4096)    request buffer (filled by caller before calling callSync)
//   [4096 .. 8160) response buffer (out_buf)
//   [8160 .. 8168) op_id (u64)
//   [8168 .. 8180) wait meta (12 bytes: kind u32, len_or_code u32, accepted u32)
export const SCRATCH_REQ_OFF: usize = 0;
export const SCRATCH_RESP_OFF: usize = 4096;
export const SCRATCH_RESP_CAP: i32 = 4064;
const SCRATCH_OPID_OFF: usize = 8160;
const SCRATCH_META_OFF: usize = 8168;

// Returns response payload length (>= 0) on completion, or negative error code on failure.
export function callSync(capId: i32, opcode: i32, reqLen: i32, scratch: usize): i32 {
  const opPtr = scratch + SCRATCH_OPID_OFF;
  const rc1 = abi_submit(capId, opcode, scratch + SCRATCH_REQ_OFF, reqLen, opPtr);
  if (rc1 != 0) return -1000 + rc1;
  const opId = load<i64>(opPtr);

  const metaPtr = scratch + SCRATCH_META_OFF;
  const rc2 = abi_wait(
    capId,
    opId,
    -1,
    scratch + SCRATCH_RESP_OFF,
    SCRATCH_RESP_CAP,
    metaPtr
  );
  if (rc2 != 0) return -2000 + rc2;

  const kind = load<u32>(metaPtr);
  const val = load<u32>(metaPtr + 4);
  if (kind != 0) return -<i32>val - 1;
  return <i32>val;
}

// ---------------------------------------------------------------------------
// UCI v1 Helpers
// ---------------------------------------------------------------------------

// Copies authenticated scope bytes into `outScopePtr`; returns scope length or < 0.
export function uciWhoamiScope(capId: i32, outScopePtr: usize, maxLen: i32, scratch: usize): i32 {
  const n = callSync(capId, UCI_WHOAMI, 0, scratch);
  if (n < 4) return -1;
  const resp = scratch + SCRATCH_RESP_OFF;
  const subLen = <i32>load<u8>(resp + 2);
  const scLen = <i32>load<u8>(resp + 3 + <usize>subLen);
  const copyLen = scLen < maxLen ? scLen : maxLen;
  memory.copy(outScopePtr, resp + 4 + <usize>subLen, <usize>copyLen);
  return copyLen;
}

// Reads key `(keyPtr, keyLen)` into `outValPtr`; returns value length (>=0), -1 if missing, < -1 on error.
export function uciGet(
  capId: i32,
  keyPtr: usize,
  keyLen: i32,
  outValPtr: usize,
  maxValLen: i32,
  scratch: usize
): i32 {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u16>(req, <u16>keyLen);
  memory.copy(req + 2, keyPtr, <usize>keyLen);
  const n = callSync(capId, UCI_GET, 2 + keyLen, scratch);
  if (n < 5) return -2;
  const resp = scratch + SCRATCH_RESP_OFF;
  const exists = load<u8>(resp);
  if (exists == 0) return -1;
  const vlen = <i32>load<u32>(resp + 1);
  const copyLen = vlen < maxValLen ? vlen : maxValLen;
  memory.copy(outValPtr, resp + 5, <usize>copyLen);
  return copyLen;
}

// ---------------------------------------------------------------------------
// UFSI v1 Helpers
// ---------------------------------------------------------------------------

export function ufsiStatExists(capId: i32, pathPtr: usize, pathLen: i32, scratch: usize): bool {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u16>(req, <u16>pathLen);
  memory.copy(req + 2, pathPtr, <usize>pathLen);
  const n = callSync(capId, UFSI_STAT, 2 + pathLen, scratch);
  if (n < 10) return false;
  return load<u8>(scratch + SCRATCH_RESP_OFF) != 0;
}

export function ufsiOpen(
  capId: i32,
  pathPtr: usize,
  pathLen: i32,
  mode: u8,
  flags: u8,
  scratch: usize
): u64 {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u8>(req, mode);
  store<u8>(req + 1, flags);
  store<u16>(req + 2, <u16>pathLen);
  memory.copy(req + 4, pathPtr, <usize>pathLen);
  const n = callSync(capId, UFSI_OPEN, 4 + pathLen, scratch);
  if (n != 8) return 0;
  return load<u64>(scratch + SCRATCH_RESP_OFF);
}

export function ufsiWrite(
  capId: i32,
  handle: u64,
  offset: u64,
  dataPtr: usize,
  dataLen: i32,
  scratch: usize
): i32 {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u64>(req, handle);
  store<u64>(req + 8, offset);
  store<u8>(req + 16, 0); // DataRefKind.inline_bytes
  store<u32>(req + 17, <u32>dataLen);
  memory.copy(req + 21, dataPtr, <usize>dataLen);
  const n = callSync(capId, UFSI_WRITE, 21 + dataLen, scratch);
  if (n != 4) return -1;
  return <i32>load<u32>(scratch + SCRATCH_RESP_OFF);
}

export function ufsiRead(
  capId: i32,
  handle: u64,
  offset: u64,
  outPtr: usize,
  maxLen: i32,
  scratch: usize
): i32 {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u64>(req, handle);
  store<u64>(req + 8, offset);
  store<u32>(req + 16, <u32>maxLen);
  const n = callSync(capId, UFSI_READ, 20, scratch);
  if (n < 6) return -1;
  const resp = scratch + SCRATCH_RESP_OFF;
  // resp[0] = eof, resp[1] = data_ref_kind, resp[2..6] = len
  const dlen = <i32>load<u32>(resp + 2);
  const copyLen = dlen < maxLen ? dlen : maxLen;
  memory.copy(outPtr, resp + 6, <usize>copyLen);
  return copyLen;
}

export function ufsiClose(capId: i32, handle: u64, scratch: usize): void {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u64>(req, handle);
  callSync(capId, UFSI_CLOSE, 8, scratch);
}

// ---------------------------------------------------------------------------
// UTI v1 Helpers (Go-style goroutines & CSP channels)
// ---------------------------------------------------------------------------

export function utiSpawn(capId: i32, funcTableIdx: u32, arg: u64, scratch: usize): u64 {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u32>(req, funcTableIdx);
  store<u64>(req + 4, arg);
  store<u32>(req + 12, 0); // default stack size
  const n = callSync(capId, UTI_SPAWN, 16, scratch);
  if (n != 8) return 0;
  return load<u64>(scratch + SCRATCH_RESP_OFF);
}

export function utiSelfId(capId: i32, scratch: usize): u64 {
  const n = callSync(capId, UTI_SELF_ID, 0, scratch);
  if (n != 8) return 0;
  return load<u64>(scratch + SCRATCH_RESP_OFF);
}

export function utiChanCreate(capId: i32, capacity: u32, scratch: usize): u64 {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u32>(req, capacity);
  const n = callSync(capId, UTI_CHAN_CREATE, 4, scratch);
  if (n != 8) return 0;
  return load<u64>(scratch + SCRATCH_RESP_OFF);
}

export function utiChanSendU32(capId: i32, ch: u64, val: u32, scratch: usize): bool {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u64>(req, ch);
  store<u32>(req + 8, 4);
  store<u32>(req + 12, val);
  return callSync(capId, UTI_CHAN_SEND, 16, scratch) >= 0;
}

export function utiChanRecvU32(capId: i32, ch: u64, scratch: usize): i32 {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u64>(req, ch);
  const n = callSync(capId, UTI_CHAN_RECV, 8, scratch);
  if (n < 9) return -1;
  const resp = scratch + SCRATCH_RESP_OFF;
  if (load<u8>(resp) != 0) return -1; // closed
  return <i32>load<u32>(resp + 5);
}

// ---------------------------------------------------------------------------
// UNI v1 Helpers (TCP networking)
// ---------------------------------------------------------------------------

export let lastBoundPort: u16 = 0;

export function uniListen(capId: i32, hostPtr: usize, hostLen: i32, port: u16, scratch: usize): u64 {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u16>(req, <u16>hostLen);
  memory.copy(req + 2, hostPtr, <usize>hostLen);
  store<u16>(req + 2 + <usize>hostLen, port);
  const n = callSync(capId, UNI_LISTEN, 4 + hostLen, scratch);
  if (n != 10) return 0;
  const resp = scratch + SCRATCH_RESP_OFF;
  lastBoundPort = load<u16>(resp + 8);
  return load<u64>(resp);
}

export function uniAccept(capId: i32, listener: u64, scratch: usize): u64 {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u64>(req, listener);
  const n = callSync(capId, UNI_ACCEPT, 8, scratch);
  if (n < 10) return 0;
  return load<u64>(scratch + SCRATCH_RESP_OFF);
}

export function uniRecv(capId: i32, conn: u64, outPtr: usize, maxLen: i32, scratch: usize): i32 {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u64>(req, conn);
  store<u32>(req + 8, <u32>maxLen);
  const n = callSync(capId, UNI_RECV, 12, scratch);
  if (n < 5) return -1;
  const resp = scratch + SCRATCH_RESP_OFF;
  const dlen = <i32>load<u32>(resp + 1);
  const copyLen = dlen < maxLen ? dlen : maxLen;
  memory.copy(outPtr, resp + 5, <usize>copyLen);
  return copyLen;
}

export function uniSend(capId: i32, conn: u64, dataPtr: usize, dataLen: i32, scratch: usize): i32 {
  let pos: i32 = 0;
  while (pos < dataLen) {
    const rem = dataLen - pos;
    const chunk = rem < 3800 ? rem : 3800;
    const req = scratch + SCRATCH_REQ_OFF;
    store<u64>(req, conn);
    store<u32>(req + 8, <u32>chunk);
    memory.copy(req + 12, dataPtr + <usize>pos, <usize>chunk);
    const n = callSync(capId, UNI_SEND, 12 + chunk, scratch);
    if (n != 4) return -1;
    pos += chunk;
  }
  return pos;
}

export function uniClose(capId: i32, handle: u64, scratch: usize): void {
  const req = scratch + SCRATCH_REQ_OFF;
  store<u64>(req, handle);
  callSync(capId, UNI_CLOSE, 8, scratch);
}
