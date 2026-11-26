/**
 * Minimal, zero-dependency ZIP reader for a HASP signed audit export.
 *
 * Reads the central directory and returns every file's name and bytes. It
 * supports what the platform writes — stored (0) and deflate (8) entries, no
 * encryption, no ZIP64 — and refuses everything else rather than guessing.
 * Directory entries (names ending in `/`) are skipped: they carry no bytes.
 *
 * A name that appears twice is refused. Unzip tools disagree on which copy
 * wins, so a duplicate lets a ZIP show one recipient a file the manifest
 * never hashed.
 */
import { inflateRawSync } from "node:zlib";

const EOCD_SIG = 0x06054b50;
const CDH_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;
const MAX_COMMENT = 0xffff;

/**
 * @param {Buffer} buf the whole ZIP file
 * @returns {Map<string, Buffer>} file path -> bytes
 * @throws {Error} on anything this reader does not support or cannot parse
 */
export function readZip(buf) {
  const eocd = findEocd(buf);
  const total = buf.readUInt16LE(eocd + 10);
  const cdSize = buf.readUInt32LE(eocd + 12);
  const cdOffset = buf.readUInt32LE(eocd + 16);
  if (total === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw new Error("ZIP64 archives are not supported");
  }
  if (cdOffset + cdSize > buf.length) throw new Error("central directory lies outside the file");

  /** @type {Map<string, Buffer>} */
  const files = new Map();
  /** @type {Set<string>} */
  const seen = new Set();
  let p = cdOffset;
  for (let i = 0; i < total; i++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== CDH_SIG) {
      throw new Error(`malformed central directory entry ${i}`);
    }
    const flags = buf.readUInt16LE(p + 8);
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localOffset = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString("utf8");
    p += 46 + nameLen + extraLen + commentLen;

    if (seen.has(name)) throw new Error(`ZIP lists ${JSON.stringify(name)} more than once`);
    seen.add(name);
    if (name.endsWith("/")) continue;
    if (flags & 0x1) throw new Error(`${JSON.stringify(name)} is encrypted`);
    if (compSize === 0xffffffff || size === 0xffffffff || localOffset === 0xffffffff) {
      throw new Error("ZIP64 archives are not supported");
    }
    if (localOffset + 30 > buf.length || buf.readUInt32LE(localOffset) !== LFH_SIG) {
      throw new Error(`malformed local header for ${JSON.stringify(name)}`);
    }
    const start =
      localOffset + 30 + buf.readUInt16LE(localOffset + 26) + buf.readUInt16LE(localOffset + 28);
    if (start + compSize > buf.length) {
      throw new Error(`${JSON.stringify(name)} extends past the end of the file`);
    }
    const raw = buf.subarray(start, start + compSize);

    let data;
    if (method === 0) data = Buffer.from(raw);
    else if (method === 8) data = inflateRawSync(raw);
    else throw new Error(`${JSON.stringify(name)} uses unsupported compression method ${method}`);
    if (data.length !== size) throw new Error(`${JSON.stringify(name)} has the wrong size`);
    files.set(name, data);
  }
  return files;
}

/** @param {Buffer} buf */
function findEocd(buf) {
  const floor = Math.max(0, buf.length - 22 - MAX_COMMENT);
  for (let i = buf.length - 22; i >= floor; i--) {
    if (buf.readUInt32LE(i) === EOCD_SIG) return i;
  }
  throw new Error("not a ZIP file (no end-of-central-directory record)");
}
