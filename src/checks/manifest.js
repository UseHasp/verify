/**
 * Check: the signed export manifest (`manifest.json`).
 *
 * A HASP signed audit export is a ZIP. `audit-export.json` signs and anchors
 * each audit entry; every other file (the CSV, the FHIR bundle, the AI
 * transcripts, ...) is bound by `manifest.json`, which lists each file in the
 * ZIP except itself with its SHA-256 and size. This module:
 *
 *  1. checks the manifest's shape;
 *  2. requires the ZIP's file set to equal the manifest's exactly — a missing
 *     or an extra file fails — and every file's SHA-256 and size to match;
 *  3. recomputes the manifest digest, SHA-256 over:
 *
 *       hasp-export-manifest-v1\n
 *       tenant_id:<tenant_id>\n
 *       created_at:<created_at>\n
 *       <sha256> <bytes> <path>\n      (one line per file, sorted by path, byte order)
 *
 *     and requires it to equal `digest` and the TSA anchor's `anchored_data`;
 *  4. verifies the Ed25519 signature over `hasp-export-manifest-v1:<digest>`
 *     against a trusted key the caller resolved independently.
 *
 * Domain separation: an entry signature is over a bare 64-character hex hash;
 * a manifest signature is over a message starting `hasp-export-manifest-v1:`.
 * Neither can be replayed as the other.
 *
 * The orchestrator (`../verify.js`) resolves the trusted key and runs the
 * RFC 3161 check on `tsa_anchor`.
 */
import { createHash, verify as edVerify } from "node:crypto";

export const MANIFEST_FILENAME = "manifest.json";
export const MANIFEST_DOMAIN = "hasp-export-manifest-v1";

const HEX64 = /^[0-9a-f]{64}$/;

/**
 * @typedef {{path: string, sha256: string, bytes: number}} ManifestFile
 * @typedef {{manifest_version: "1.0", tenant_id: string, created_at: string, files: ManifestFile[], digest: string,
 *   signature: {algo: "ed25519", key_id: string, public_key_pem: string, value: string},
 *   tsa_anchor: {tsa_url: string, tsa_cacert_url: string, tsa_tsr_base64: string, anchored_data: string, anchored_at: string}}} Manifest
 */

/**
 * Shape + file-set + hash + digest check. No key, no network.
 *
 * @param {unknown} manifest parsed manifest.json
 * @param {Map<string, Buffer>} files every file in the ZIP (directory entries excluded), manifest.json included
 * @returns {{ok: true, manifest: Manifest, count: number} | {ok: false, error: string}}
 */
export function checkManifestFiles(manifest, files) {
  const shape = checkShape(manifest);
  if (!shape.ok) return shape;
  const m = /** @type {Manifest} */ (manifest);

  const listed = new Set();
  let previous = null;
  for (const f of m.files) {
    if (previous !== null && Buffer.compare(Buffer.from(previous), Buffer.from(f.path)) >= 0) {
      return {
        ok: false,
        error: "manifest files are not sorted by path, or a path is listed twice",
      };
    }
    previous = f.path;
    listed.add(f.path);
  }

  for (const name of files.keys()) {
    if (name !== MANIFEST_FILENAME && !listed.has(name)) {
      return { ok: false, error: `extra file not in the manifest: ${name}` };
    }
  }
  for (const f of m.files) {
    const bytes = files.get(f.path);
    if (bytes === undefined)
      return { ok: false, error: `file listed in the manifest is missing: ${f.path}` };
    if (bytes.length !== f.bytes || sha256(bytes) !== f.sha256) {
      return { ok: false, error: `file does not match its manifest hash: ${f.path}` };
    }
  }

  const digest = manifestDigest(m);
  if (digest !== m.digest) {
    return { ok: false, error: "manifest digest does not match its contents" };
  }
  if (m.tsa_anchor.anchored_data !== digest) {
    return { ok: false, error: "manifest TSA anchor is not over the manifest digest" };
  }
  return { ok: true, manifest: m, count: m.files.length };
}

/**
 * @param {Manifest} manifest
 * @param {import("node:crypto").KeyObject} publicKey trusted key, resolved independently of the manifest
 * @returns {{ok: true} | {ok: false, error: string}}
 */
export function checkManifestSignature(manifest, publicKey) {
  const parts = manifest.signature.value.split(":");
  if (parts.length !== 2 || parts[0] !== "ed25519") {
    return { ok: false, error: "manifest signature format invalid" };
  }
  const message = Buffer.from(`${MANIFEST_DOMAIN}:${manifest.digest}`, "utf8");
  if (!edVerify(null, message, publicKey, Buffer.from(parts[1], "base64"))) {
    return { ok: false, error: "manifest signature invalid" };
  }
  return { ok: true };
}

/** @param {Manifest} m */
export function manifestDigest(m) {
  let text = `${MANIFEST_DOMAIN}\ntenant_id:${m.tenant_id}\ncreated_at:${m.created_at}\n`;
  for (const f of m.files) text += `${f.sha256} ${f.bytes} ${f.path}\n`;
  return sha256(Buffer.from(text, "utf8"));
}

/** @param {string} s */
function hasControlChar(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

/** @param {Buffer} b */
function sha256(b) {
  return createHash("sha256").update(b).digest("hex");
}

/**
 * @param {unknown} m
 * @returns {{ok: true} | {ok: false, error: string}}
 */
function checkShape(m) {
  const bad = (/** @type {string} */ why) => ({
    ok: /** @type {const} */ (false),
    error: `manifest ${why}`,
  });
  if (!m || typeof m !== "object") return bad("is not an object");
  const o = /** @type {Record<string, any>} */ (m);
  if (o.manifest_version !== "1.0")
    return bad(`version ${JSON.stringify(o.manifest_version)} is not supported`);
  if (typeof o.tenant_id !== "string" || o.tenant_id === "") return bad("has no tenant_id");
  if (typeof o.created_at !== "string" || Number.isNaN(Date.parse(o.created_at)))
    return bad("has no valid created_at");
  if (typeof o.digest !== "string" || !HEX64.test(o.digest)) return bad("has no valid digest");
  if (!Array.isArray(o.files)) return bad("has no files array");
  for (const f of o.files) {
    if (
      !f ||
      typeof f.path !== "string" ||
      f.path === "" ||
      f.path === MANIFEST_FILENAME ||
      f.path.endsWith("/") ||
      hasControlChar(f.path) ||
      typeof f.sha256 !== "string" ||
      !HEX64.test(f.sha256) ||
      !Number.isSafeInteger(f.bytes) ||
      f.bytes < 0
    ) {
      return bad(`has an invalid file entry: ${JSON.stringify(f?.path ?? null)}`);
    }
  }
  const s = o.signature;
  if (
    s?.algo !== "ed25519" ||
    typeof s.key_id !== "string" ||
    typeof s.public_key_pem !== "string" ||
    typeof s.value !== "string"
  ) {
    return bad("has no valid signature block");
  }
  const a = o.tsa_anchor;
  if (
    !a ||
    typeof a.tsa_url !== "string" ||
    typeof a.tsa_cacert_url !== "string" ||
    typeof a.tsa_tsr_base64 !== "string" ||
    typeof a.anchored_data !== "string" ||
    typeof a.anchored_at !== "string"
  ) {
    return bad("has no valid tsa_anchor block");
  }
  return { ok: true };
}
