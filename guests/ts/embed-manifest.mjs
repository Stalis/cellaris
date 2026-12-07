#!/usr/bin/env bun
// Embeds a UTF-8 TOML service manifest into a Wasm 1.0 binary as Custom Section
// "cellaris.manifest" (sec_id = 0) right after the 8-byte `\0asm\x01\x00\x00\x00` header.
// Re-running replaces any pre-existing "cellaris.manifest" section.
//
// Usage: bun run embed-manifest.mjs <in.wasm> <manifest.toml> <out.wasm>
import { readFileSync, writeFileSync } from "node:fs";

const SECTION_NAME = "cellaris.manifest";
const WASM_MAGIC = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

function encodeU32Leb(val) {
  const out = [];
  let v = val >>> 0;
  while (true) {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
    if (v === 0) break;
  }
  return new Uint8Array(out);
}

function decodeU32Leb(buf, offset) {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < buf.length && shift < 35) {
    const b = buf[pos++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value: result >>> 0, next: pos };
    shift += 7;
  }
  throw new Error("Invalid LEB128 in Wasm binary");
}

function stripExistingManifest(wasm) {
  const chunks = [];
  let pos = 8;
  while (pos < wasm.length) {
    const start = pos;
    const secId = wasm[pos++];
    const { value: secLen, next: bodyStart } = decodeU32Leb(wasm, pos);
    const secEnd = bodyStart + secLen;
    if (secEnd > wasm.length) throw new Error("Truncated Wasm section");

    let skip = false;
    if (secId === 0) {
      const { value: nameLen, next: nameStart } = decodeU32Leb(wasm, bodyStart);
      if (nameStart + nameLen <= secEnd) {
        const name = new TextDecoder().decode(wasm.subarray(nameStart, nameStart + nameLen));
        if (name === SECTION_NAME) skip = true;
      }
    }
    if (!skip) chunks.push(wasm.subarray(start, secEnd));
    pos = secEnd;
  }
  return chunks;
}

const [, , inPath, tomlPath, outPath] = process.argv;
if (!inPath || !tomlPath || !outPath) {
  console.error("Usage: bun run embed-manifest.mjs <in.wasm> <manifest.toml> <out.wasm>");
  process.exit(2);
}

const wasm = new Uint8Array(readFileSync(inPath));
if (wasm.length < 8 || !WASM_MAGIC.every((b, i) => wasm[i] === b)) {
  console.error(`embed-manifest: ${inPath} is not a valid Wasm 1.0 binary`);
  process.exit(1);
}

const toml = new Uint8Array(readFileSync(tomlPath));
if (!new TextDecoder().decode(toml).match(/^\s*id\s*=\s*"[^"]+"/m)) {
  console.error(`embed-manifest: ${tomlPath} is missing required id = "..." field`);
  process.exit(1);
}

const nameBytes = new TextEncoder().encode(SECTION_NAME);
const nameLenLeb = encodeU32Leb(nameBytes.length);
const bodyLen = nameLenLeb.length + nameBytes.length + toml.length;
const secLenLeb = encodeU32Leb(bodyLen);

const restChunks = stripExistingManifest(wasm);
const totalLen =
  8 + 1 + secLenLeb.length + bodyLen + restChunks.reduce((acc, c) => acc + c.length, 0);

const out = new Uint8Array(totalLen);
let off = 0;
out.set(wasm.subarray(0, 8), off); off += 8;
out[off++] = 0x00;
out.set(secLenLeb, off); off += secLenLeb.length;
out.set(nameLenLeb, off); off += nameLenLeb.length;
out.set(nameBytes, off); off += nameBytes.length;
out.set(toml, off); off += toml.length;
for (const chunk of restChunks) {
  out.set(chunk, off);
  off += chunk.length;
}

writeFileSync(outPath, out);
console.log(`Embedded "${SECTION_NAME}" (${toml.length} bytes) into ${outPath}`);
