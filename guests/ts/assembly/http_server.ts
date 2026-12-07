// Sandboxed Cellaris HTTP/1.1 Web Server written in AssemblyScript (TypeScript -> Wasm).
//
// Uses all 4 Cellaris interfaces strictly via `"cellaris"` hostcalls:
//   * UCI v1  — scoped config (`<scope>host`, `<scope>port`, `<scope>title`, `<scope>max_requests`)
//   * UFSI v1 — static file serving (`/index.html`, `/<file>`) from RAMFS
//   * UNI v1  — TCP listener & async HTTP/1.1 streams
//   * UTI v1  — Go-style goroutine per connection + channel-based buffer pool semaphore

import {
  IFACE_UCI,
  IFACE_UFSI,
  IFACE_UNI,
  IFACE_UTI,
  bytesEndsWithAscii,
  bytesEqAscii,
  findCapability,
  indexOfByte,
  lastBoundPort,
  logAscii,
  logBytes,
  parseU32Dec,
  uciGet,
  uciWhoamiScope,
  ufsiClose,
  ufsiOpen,
  ufsiRead,
  ufsiStatExists,
  ufsiWrite,
  uniAccept,
  uniClose,
  uniListen,
  uniRecv,
  uniSend,
  utiChanCreate,
  utiChanRecvU32,
  utiChanSendU32,
  utiSelfId,
  utiSpawn,
  writeAscii,
  writeU64Dec,
} from "./cellaris";

const POOL_SLOTS: i32 = 8;
const SLOT_SIZE: usize = 16384; // 16 KiB per concurrent goroutine
// Inside each slot:
//   [0 .. 2048)     HTTP request buffer
//   [2048 .. 4096)  HTTP response / file body buffer
//   [4096 .. 4608)  HTTP headers / log formatting buffer
//   [8192 .. 16384) Cellaris wire scratch (8 KiB)
const OFF_REQ: usize = 0;
const OFF_BODY: usize = 2048;
const OFF_HDR: usize = 4096;
const OFF_SCRATCH: usize = 8192;

let gUniCap: i32 = 0;
let gUtiCap: i32 = 0;
let gUfsiCap: i32 = 0;
let gUciCap: i32 = 0;

let gPoolCh: u64 = 0;
let gDoneCh: u64 = 0;
let gPoolBase: usize = 0;
let gConnTable: usize = 0; // POOL_SLOTS * 8 bytes

let gTitlePtr: usize = 0;
let gTitleLen: i32 = 0;
let gScopePtr: usize = 0;
let gScopeLen: i32 = 0;
let gReqCounter: u32 = 0;

function sendHttpResponse(
  conn: u64,
  status: string,
  contentType: string,
  bodyPtr: usize,
  bodyLen: i32,
  hdrBuf: usize,
  scratch: usize
): void {
  let pos: i32 = 0;
  pos += writeAscii(hdrBuf + <usize>pos, "HTTP/1.1 ");
  pos += writeAscii(hdrBuf + <usize>pos, status);
  pos += writeAscii(hdrBuf + <usize>pos, "\r\nContent-Type: ");
  pos += writeAscii(hdrBuf + <usize>pos, contentType);
  pos += writeAscii(hdrBuf + <usize>pos, "\r\nContent-Length: ");
  pos += writeU64Dec(hdrBuf + <usize>pos, <u64>bodyLen);
  pos += writeAscii(
    hdrBuf + <usize>pos,
    "\r\nConnection: close\r\nX-Powered-By: Cellaris-AssemblyScript\r\n\r\n"
  );
  uniSend(gUniCap, conn, hdrBuf, pos, scratch);
  if (bodyLen > 0) {
    uniSend(gUniCap, conn, bodyPtr, bodyLen, scratch);
  }
}

function contentTypeFor(pathPtr: usize, pathLen: i32): string {
  if (bytesEndsWithAscii(pathPtr, pathLen, ".html")) return "text/html; charset=utf-8";
  if (bytesEndsWithAscii(pathPtr, pathLen, ".json")) return "application/json";
  if (bytesEndsWithAscii(pathPtr, pathLen, ".css")) return "text/css; charset=utf-8";
  if (bytesEndsWithAscii(pathPtr, pathLen, ".js")) return "application/javascript";
  return "text/plain; charset=utf-8";
}

// Goroutine entrypoint: signature `(u64) -> i64` matching UTI.SPAWN contract.
function handleConn(slotId: u64): i64 {
  const slot: usize = <usize>slotId;
  const base = gPoolBase + slot * SLOT_SIZE;
  const reqBuf = base + OFF_REQ;
  const bodyBuf = base + OFF_BODY;
  const hdrBuf = base + OFF_HDR;
  const scratch = base + OFF_SCRATCH;
  const conn = load<u64>(gConnTable + slot * 8);

  const gid = utiSelfId(gUtiCap, scratch);
  gReqCounter += 1;
  const reqNum = gReqCounter;

  const n = uniRecv(gUniCap, conn, reqBuf, 2048, scratch);
  if (n > 0) {
    // Parse "GET /path HTTP/1.1\r\n..."
    let lineEnd = indexOfByte(reqBuf, n, 13); // '\r'
    if (lineEnd < 0) lineEnd = indexOfByte(reqBuf, n, 10); // '\n'
    if (lineEnd < 0) lineEnd = n;

    const sp1 = indexOfByte(reqBuf, lineEnd, 32); // ' '
    if (sp1 <= 0 || !bytesEqAscii(reqBuf, sp1, "GET")) {
      const blen = writeAscii(bodyBuf, "Bad Request\n");
      sendHttpResponse(conn, "400 Bad Request", "text/plain", bodyBuf, blen, hdrBuf, scratch);
    } else {
      const restPtr = reqBuf + <usize>(sp1 + 1);
      const restLen = lineEnd - (sp1 + 1);
      let sp2 = indexOfByte(restPtr, restLen, 32);
      if (sp2 < 0) sp2 = restLen;
      const qmark = indexOfByte(restPtr, sp2, 63); // '?'
      const pathLen = qmark >= 0 ? qmark : sp2;
      const pathPtr = restPtr;

      // Log "[ts g=<gid> req=#<n>] GET <path>"
      let lpos: i32 = 0;
      lpos += writeAscii(hdrBuf + <usize>lpos, "[ts g=");
      lpos += writeU64Dec(hdrBuf + <usize>lpos, gid);
      lpos += writeAscii(hdrBuf + <usize>lpos, " req=#");
      lpos += writeU64Dec(hdrBuf + <usize>lpos, <u64>reqNum);
      lpos += writeAscii(hdrBuf + <usize>lpos, "] GET ");
      memory.copy(hdrBuf + <usize>lpos, pathPtr, <usize>pathLen);
      lpos += pathLen;
      logBytes(hdrBuf, lpos);

      if (bytesEqAscii(pathPtr, pathLen, "/health")) {
        const blen = writeAscii(bodyBuf, "ok\n");
        sendHttpResponse(conn, "200 OK", "text/plain", bodyBuf, blen, hdrBuf, scratch);
      } else if (bytesEqAscii(pathPtr, pathLen, "/api/info")) {
        let jpos: i32 = 0;
        jpos += writeAscii(bodyBuf + <usize>jpos, "{\"server\":\"");
        memory.copy(bodyBuf + <usize>jpos, gTitlePtr, <usize>gTitleLen);
        jpos += gTitleLen;
        jpos += writeAscii(bodyBuf + <usize>jpos, "\",\"lang\":\"AssemblyScript\",\"scope\":\"");
        memory.copy(bodyBuf + <usize>jpos, gScopePtr, <usize>gScopeLen);
        jpos += gScopeLen;
        jpos += writeAscii(bodyBuf + <usize>jpos, "\",\"requests\":");
        jpos += writeU64Dec(bodyBuf + <usize>jpos, <u64>reqNum);
        jpos += writeAscii(bodyBuf + <usize>jpos, ",\"goroutine\":");
        jpos += writeU64Dec(bodyBuf + <usize>jpos, gid);
        jpos += writeAscii(bodyBuf + <usize>jpos, "}\n");
        sendHttpResponse(conn, "200 OK", "application/json", bodyBuf, jpos, hdrBuf, scratch);
      } else {
        // Serve static file from UFSI ("/" -> "/index.html")
        let fsPathPtr = pathPtr;
        let fsPathLen = pathLen;
        if (bytesEqAscii(pathPtr, pathLen, "/")) {
          fsPathPtr = hdrBuf;
          fsPathLen = writeAscii(hdrBuf, "/index.html");
        }

        let served = false;
        if (gUfsiCap != 0) {
          const fh = ufsiOpen(gUfsiCap, fsPathPtr, fsPathLen, 1, 0, scratch); // mode=read
          if (fh != 0) {
            const rlen = ufsiRead(gUfsiCap, fh, 0, bodyBuf, 2048, scratch);
            ufsiClose(gUfsiCap, fh, scratch);
            if (rlen >= 0) {
              const ctype = contentTypeFor(fsPathPtr, fsPathLen);
              sendHttpResponse(conn, "200 OK", ctype, bodyBuf, rlen, hdrBuf, scratch);
              served = true;
            }
          }
        }
        if (!served) {
          const blen = writeAscii(bodyBuf, "Not Found\n");
          sendHttpResponse(conn, "404 Not Found", "text/plain", bodyBuf, blen, hdrBuf, scratch);
        }
      }
    }
  }

  uniClose(gUniCap, conn, scratch);
  if (gDoneCh != 0) {
    utiChanSendU32(gUtiCap, gDoneCh, 1, scratch);
  }
  // Return buffer slot back to pool channel
  utiChanSendU32(gUtiCap, gPoolCh, <u32>slotId, scratch);
  return 0;
}

export function _start(): i32 {
  // Allocate all static arenas up front (zero heap allocation inside goroutines!).
  const mainScratch = heap.alloc(8192);
  gPoolBase = heap.alloc(<usize>POOL_SLOTS * SLOT_SIZE);
  gConnTable = heap.alloc(<usize>POOL_SLOTS * 8);
  gTitlePtr = heap.alloc(128);
  gScopePtr = heap.alloc(64);
  const hostBuf = heap.alloc(64);
  const keyBuf = heap.alloc(128);
  const valBuf = heap.alloc(128);
  const logBuf = heap.alloc(512);

  gUniCap = findCapability(IFACE_UNI, 1, mainScratch);
  if (gUniCap == 0) {
    logAscii("No UNI v1 capability granted!", logBuf);
    return 1;
  }
  gUtiCap = findCapability(IFACE_UTI, 1, mainScratch);
  if (gUtiCap == 0) {
    logAscii("No UTI v1 capability granted!", logBuf);
    return 1;
  }
  gUfsiCap = findCapability(IFACE_UFSI, 1, mainScratch);
  gUciCap = findCapability(IFACE_UCI, 1, mainScratch);

  // Defaults
  let hostLen = writeAscii(hostBuf, "127.0.0.1");
  let port: u16 = 8080;
  let maxRequests: u32 = 0;
  gTitleLen = writeAscii(gTitlePtr, "Cellaris AssemblyScript HTTP Server");
  gScopeLen = writeAscii(gScopePtr, "default.");

  // Load scoped config from UCI v1 if granted
  if (gUciCap != 0) {
    const slen = uciWhoamiScope(gUciCap, gScopePtr, 64, mainScratch);
    if (slen > 0) {
      gScopeLen = slen;

      // <scope>host
      memory.copy(keyBuf, gScopePtr, <usize>slen);
      let klen = slen + writeAscii(keyBuf + <usize>slen, "host");
      let vlen = uciGet(gUciCap, keyBuf, klen, valBuf, 64, mainScratch);
      if (vlen > 0) {
        memory.copy(hostBuf, valBuf, <usize>vlen);
        hostLen = vlen;
      }

      // <scope>port
      memory.copy(keyBuf, gScopePtr, <usize>slen);
      klen = slen + writeAscii(keyBuf + <usize>slen, "port");
      vlen = uciGet(gUciCap, keyBuf, klen, valBuf, 32, mainScratch);
      if (vlen > 0) {
        port = <u16>parseU32Dec(valBuf, vlen, <u32>port);
      }

      // <scope>title
      memory.copy(keyBuf, gScopePtr, <usize>slen);
      klen = slen + writeAscii(keyBuf + <usize>slen, "title");
      vlen = uciGet(gUciCap, keyBuf, klen, valBuf, 128, mainScratch);
      if (vlen > 0) {
        memory.copy(gTitlePtr, valBuf, <usize>vlen);
        gTitleLen = vlen;
      }

      // <scope>max_requests
      memory.copy(keyBuf, gScopePtr, <usize>slen);
      klen = slen + writeAscii(keyBuf + <usize>slen, "max_requests");
      vlen = uciGet(gUciCap, keyBuf, klen, valBuf, 32, mainScratch);
      if (vlen > 0) {
        maxRequests = parseU32Dec(valBuf, vlen, 0);
      }
    }
  }

  // Seed default /index.html in UFSI if missing
  if (gUfsiCap != 0) {
    const idxPathLen = writeAscii(keyBuf, "/index.html");
    if (!ufsiStatExists(gUfsiCap, keyBuf, idxPathLen, mainScratch)) {
      const fh = ufsiOpen(gUfsiCap, keyBuf, idxPathLen, 3, 1, mainScratch); // read_write + create
      if (fh != 0) {
        let hpos: i32 = 0;
        hpos += writeAscii(logBuf + <usize>hpos, "<!doctype html><html><body><h1>");
        memory.copy(logBuf + <usize>hpos, gTitlePtr, <usize>gTitleLen);
        hpos += gTitleLen;
        hpos += writeAscii(
          logBuf + <usize>hpos,
          "</h1><p>Served from TypeScript (AssemblyScript) inside Cellaris Wasm Sandbox (UNI + UFSI + UCI + UTI).</p></body></html>\n"
        );
        ufsiWrite(gUfsiCap, fh, 0, logBuf, hpos, mainScratch);
        ufsiClose(gUfsiCap, fh, mainScratch);
      }
    }
  }

  // Bind TCP listener via UNI v1
  const listener = uniListen(gUniCap, hostBuf, hostLen, port, mainScratch);
  if (listener == 0) {
    logAscii("UNI listen failed (check --net-scope)!", logBuf);
    return 1;
  }

  let p: i32 = 0;
  p += writeAscii(logBuf + <usize>p, "TS HTTP server listening on http://");
  memory.copy(logBuf + <usize>p, hostBuf, <usize>hostLen);
  p += hostLen;
  p += writeAscii(logBuf + <usize>p, ":");
  p += writeU64Dec(logBuf + <usize>p, <u64>lastBoundPort);
  p += writeAscii(logBuf + <usize>p, "/ (title=\"");
  memory.copy(logBuf + <usize>p, gTitlePtr, <usize>gTitleLen);
  p += gTitleLen;
  p += writeAscii(logBuf + <usize>p, "\")");
  logBytes(logBuf, p);

  // Initialize Go-style UTI buffer pool channel
  gPoolCh = utiChanCreate(gUtiCap, <u32>POOL_SLOTS, mainScratch);
  if (gPoolCh == 0) return 1;
  for (let i: u32 = 0; i < <u32>POOL_SLOTS; i++) {
    utiChanSendU32(gUtiCap, gPoolCh, i, mainScratch);
  }
  if (maxRequests > 0) {
    gDoneCh = utiChanCreate(gUtiCap, maxRequests, mainScratch);
  }

  // Obtain Wasm table[0] index of `handleConn` for UTI.SPAWN
  const workerFn: (slot: u64) => i64 = handleConn;
  const workerIdx: u32 = workerFn.index;

  let accepted: u32 = 0;
  while (maxRequests == 0 || accepted < maxRequests) {
    const conn = uniAccept(gUniCap, listener, mainScratch);
    if (conn == 0) break;
    const slotId = utiChanRecvU32(gUtiCap, gPoolCh, mainScratch);
    if (slotId < 0) {
      uniClose(gUniCap, conn, mainScratch);
      break;
    }
    store<u64>(gConnTable + <usize>slotId * 8, conn);
    accepted += 1;
    utiSpawn(gUtiCap, workerIdx, <u64>slotId, mainScratch);
  }

  // Drain in-flight goroutines before clean shutdown
  if (maxRequests > 0) {
    for (let d: u32 = 0; d < maxRequests; d++) {
      utiChanRecvU32(gUtiCap, gDoneCh, mainScratch);
    }
    logAscii("TS HTTP server cleanly served all requests and exited.", logBuf);
  }

  uniClose(gUniCap, listener, mainScratch);
  return 0;
}
