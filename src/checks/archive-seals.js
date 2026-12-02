/**
 * Check: restored archive seals (`archive-seals.json`).
 *
 * Audit history older than the database keeps (an Enterprise contract's
 * extended retention) lives only in sealed objects in write-once storage. A
 * restore request returns a signed export package whose `audit-export.json`
 * carries the restored entries and whose `archive-seals.json` lists the sealed
 * objects they came from, each shipped verbatim under `seals/`. The manifest
 * binds every file. This module checks the seals:
 *
 *  1. every seal object's SHA-256 is the `content_hash` the list states;
 *  2. every entry of `audit-export.json` is, field for field, an entry of one
 *     of the listed seals (the assembled export adds nothing and changes
 *     nothing; `seq` and the first entry's `prev_hash` are the export's own);
 *  3. every seal's content hash is covered by an RFC 3161 token, and by a
 *     renewal chain when its authority's certificate would have expired.
 *
 * Renewal chain (an Evidence Record Syntax, RFC 4998, style chain). Token 0
 * timestamps the seal's content hash. Token i > 0 timestamps
 *
 *     SHA-256( content_hash bytes || token i-1 bytes )
 *
 * so each renewal commits to the previous token and to the data it protects.
 * A token is valid for the chain when its signer's certificate was valid at
 * the moment its successor was issued (`openssl ts -verify -attime`), the
 * newest token when it is valid now; and genTimes strictly increase. The
 * seal is attested as of token 0's genTime.
 *
 * The seal's entries are signed entries of the tenant's chain: the assembled
 * export, which equals them, is verified by the ordinary checks (hash chain,
 * published key, signatures). Those entries sit in an interior or purged part
 * of the chain, so the ordinary anchoring check has no chain anchor for them;
 * the seal's timestamp is their evidence of existence instead.
 */
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { promisify } from "node:util";
import { assertOpenssl, checkTsa, errMessage, parseGenTime } from "./tsa.js";

const execFileP = promisify(execFile);

export const ARCHIVE_SEALS_FILENAME = "archive-seals.json";

// A seal's token may predate the newest entry it covers by clock skew only.
const BACKDATING_SKEW_MS = 5 * 60 * 1000;

const HEX64 = /^[0-9a-f]{64}$/;

/**
 * @typedef {{tsa_url?: string, tsa_cacert_url?: string, tsa_tsr_base64: string}} SealToken
 * @typedef {{id: string, file: string, content_hash: string, tokens: SealToken[]}} SealRecord
 * @typedef {{ok: true, seals: number, entries: number, attested: Array<{id: string, genTime: string, renewals: number}> | null}
 *   | {ok: false, error: string}} ArchiveSealsResult
 */

/**
 * @param {unknown} envelope the package's parsed audit-export.json
 * @param {Map<string, Buffer>} files every file in the package
 * @param {{skipTsa?: boolean, opensslPath?: string, caFile?: string, allowUntrustedTsa?: boolean, fetcher?: typeof fetch, now?: Date}} [opts]
 * @returns {Promise<ArchiveSealsResult>}
 */
export async function checkArchiveSeals(envelope, files, opts = {}) {
  const listBytes = files.get(ARCHIVE_SEALS_FILENAME);
  if (!listBytes) return { ok: false, error: `${ARCHIVE_SEALS_FILENAME} is missing` };

  /** @type {any} */
  let list;
  try {
    list = JSON.parse(listBytes.toString("utf8"));
  } catch (err) {
    return { ok: false, error: `${ARCHIVE_SEALS_FILENAME} is not valid JSON: ${errMessage(err)}` };
  }

  const shape = checkShape(list);
  if (!shape.ok) return shape;

  // 1 + 2: bytes, then entries.
  /** @type {Map<string, any>} */
  const sealEntries = new Map();
  for (const seal of /** @type {SealRecord[]} */ (list.seals)) {
    const bytes = files.get(seal.file);
    if (!bytes)
      return { ok: false, error: `seal ${seal.id}: ${seal.file} is missing from the package` };

    const actual = createHash("sha256").update(bytes).digest("hex");
    if (actual !== seal.content_hash) {
      return {
        ok: false,
        error: `seal ${seal.id}: ${seal.file} hashes to ${actual}, not the ${seal.content_hash} its timestamp covers`,
      };
    }

    /** @type {any} */
    let object;
    try {
      object = JSON.parse(bytes.toString("utf8"));
    } catch (err) {
      return {
        ok: false,
        error: `seal ${seal.id}: ${seal.file} is not valid JSON: ${errMessage(err)}`,
      };
    }
    if (!Array.isArray(object?.entries)) {
      return { ok: false, error: `seal ${seal.id}: ${seal.file} carries no entries` };
    }

    for (const entry of object.entries) {
      if (!entry || typeof entry !== "object" || typeof entry.id !== "string") {
        return {
          ok: false,
          error: `seal ${seal.id}: ${seal.file} holds an entry that is not an object with an id`,
        };
      }
      if (sealEntries.has(entry.id)) {
        return { ok: false, error: `entry ${entry.id} is in more than one seal` };
      }
      // An entry the sealed object does not name a key for was signed under the
      // key the object itself names.
      sealEntries.set(entry.id, {
        entry,
        sealId: seal.id,
        keyId: entry.key_id ?? object.verification?.key_id,
      });
    }
  }

  const exported = /** @type {any} */ (envelope)?.entries;
  if (!Array.isArray(exported)) return { ok: false, error: "audit-export.json carries no entries" };

  /** @type {Map<string, number>} newest entry created_at (ms) per seal */
  const newest = new Map();
  for (const [index, entry] of exported.entries()) {
    if (!entry || typeof entry !== "object" || typeof entry.id !== "string") {
      return {
        ok: false,
        error: `audit-export.json entry ${index + 1} is not an object with an id`,
      };
    }
    const sealed = sealEntries.get(entry.id);
    if (!sealed) {
      return {
        ok: false,
        error: `entry ${entry.id} (seq ${entry.seq}) is in no listed seal: it is not archive evidence`,
      };
    }
    if (!sameEntry(entry, sealed.entry, index === 0)) {
      return {
        ok: false,
        error: `entry ${entry.id} (seq ${entry.seq}) differs from the entry sealed in ${sealed.sealId}`,
      };
    }
    // A time that cannot be read would let the backdating check below pass for
    // want of a number to compare.
    const createdMs = Date.parse(entry.created_at);
    if (Number.isNaN(createdMs)) {
      return {
        ok: false,
        error: `entry ${entry.id} (seq ${entry.seq}) has no readable created_at`,
      };
    }
    // The key that vouches for an entry is the one its sealed object names.
    if (entry.key_id !== undefined && sealed.keyId !== undefined && entry.key_id !== sealed.keyId) {
      return {
        ok: false,
        error: `entry ${entry.id} (seq ${entry.seq}) names key ${entry.key_id}, but ${sealed.sealId} sealed it under ${sealed.keyId}`,
      };
    }
    newest.set(sealed.sealId, Math.max(newest.get(sealed.sealId) ?? 0, createdMs));
  }

  if (opts.skipTsa) {
    return { ok: true, seals: list.seals.length, entries: exported.length, attested: null };
  }

  // 3: timestamps.
  /** @type {Array<{id: string, genTime: string, renewals: number}>} */
  const attested = [];
  for (const seal of /** @type {SealRecord[]} */ (list.seals)) {
    const result = await checkSealTokens(seal, opts);
    if (!result.ok) return { ok: false, error: `seal ${seal.id}: ${result.error}` };

    const covers = newest.get(seal.id);
    if (covers !== undefined && Date.parse(result.firstGenTime) < covers - BACKDATING_SKEW_MS) {
      return {
        ok: false,
        error: `seal ${seal.id}: its first timestamp (${result.firstGenTime}) predates an entry it seals — backdated`,
      };
    }
    attested.push({ id: seal.id, genTime: result.firstGenTime, renewals: seal.tokens.length - 1 });
  }

  return { ok: true, seals: list.seals.length, entries: exported.length, attested };
}

/**
 * The digest renewal `index` timestamps, hex: SHA-256(content hash bytes ||
 * previous token bytes). Token 0 timestamps the content hash itself.
 *
 * @param {string} contentHash hex
 * @param {SealToken[]} tokens
 * @param {number} index
 * @returns {string}
 */
export function renewalDigest(contentHash, tokens, index) {
  if (index === 0) return contentHash;
  return createHash("sha256")
    .update(Buffer.from(contentHash, "hex"))
    .update(Buffer.from(tokens[index - 1].tsa_tsr_base64, "base64"))
    .digest("hex");
}

/**
 * @param {SealRecord} seal
 * @param {{opensslPath?: string, caFile?: string, allowUntrustedTsa?: boolean, fetcher?: typeof fetch, now?: Date}} opts
 * @returns {Promise<{ok: true, firstGenTime: string} | {ok: false, error: string}>}
 */
async function checkSealTokens(seal, opts) {
  const openssl = opts.opensslPath ?? "openssl";
  try {
    await assertOpenssl(openssl);
  } catch (err) {
    return { ok: false, error: errMessage(err) };
  }

  // genTimes first: a token is validated at the moment its successor was
  // issued, which needs the successor's time before anything is verified.
  const tmp = await mkdtemp(resolve(tmpdir(), "hasp-verify-seal-"));
  /** @type {string[]} */
  const genTimes = [];
  try {
    for (const [i, token] of seal.tokens.entries()) {
      const path = resolve(tmp, `token-${i}.tsr`);
      await writeFile(path, Buffer.from(token.tsa_tsr_base64, "base64"));
      const genTime = await parseGenTime(execFileP, openssl, path);
      if (!genTime) return { ok: false, error: `token ${i}'s genTime could not be parsed` };
      if (i > 0 && !(Date.parse(genTime) > Date.parse(genTimes[i - 1]))) {
        return {
          ok: false,
          error: `token ${i} (${genTime}) is not later than token ${i - 1} (${genTimes[i - 1]})`,
        };
      }
      genTimes.push(genTime);
    }
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }

  const now = opts.now ?? new Date();
  const anchors = seal.tokens.map((token, i) => ({
    tsa_url: token.tsa_url ?? "",
    tsa_cacert_url: token.tsa_cacert_url ?? "",
    tsa_tsr_base64: token.tsa_tsr_base64,
    anchored_data: renewalDigest(seal.content_hash, seal.tokens, i),
    // Each token is valid when its successor is issued; the newest, now.
    verify_at: Math.floor(
      (i < genTimes.length - 1 ? Date.parse(genTimes[i + 1]) : now.getTime()) / 1000,
    ),
  }));

  const result = await checkTsa(
    { verification: { tsa_anchor_chain: anchors } },
    {
      fetcher: opts.fetcher,
      opensslPath: opts.opensslPath,
      caFile: opts.caFile,
      allowUntrustedTsa: opts.allowUntrustedTsa,
    },
  );
  if (!result.ok) return { ok: false, error: result.error };

  return { ok: true, firstGenTime: genTimes[0] };
}

/**
 * Entry equality between the assembled export and its seal. `seq` is the
 * export's own numbering; the first entry of a restored range keeps the
 * `prev_hash` its seal carries, so the comparison ignores nothing else.
 *
 * @param {any} exported
 * @param {any} sealed
 * @param {boolean} first
 */
function sameEntry(exported, sealed, first) {
  const strip = (/** @type {any} */ e) => {
    const { seq: _seq, prev_hash: _prev, key_id: _key, ...rest } = e;
    return rest;
  };
  if (JSON.stringify(sortKeys(strip(exported))) !== JSON.stringify(sortKeys(strip(sealed))))
    return false;
  // Inside a range the link is part of the proof; at its first entry the
  // export may legitimately carry the link its seal carried or none.
  return first || exported.prev_hash === sealed.prev_hash || sealed.prev_hash === undefined;
}

/**
 * @param {any} value
 * @returns {any}
 */
function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((k) => [k, sortKeys(value[k])]),
    );
  }
  return value;
}

/** @param {any} list */
function checkShape(list) {
  if (list?.version !== "1.0" || !Array.isArray(list.seals) || list.seals.length === 0) {
    return {
      ok: /** @type {const} */ (false),
      error: `${ARCHIVE_SEALS_FILENAME} must be {version: "1.0", seals: [...]} with at least one seal`,
    };
  }
  for (const seal of list.seals) {
    if (
      typeof seal?.id !== "string" ||
      typeof seal.file !== "string" ||
      !seal.file.startsWith("seals/")
    ) {
      return {
        ok: /** @type {const} */ (false),
        error: "every seal needs an id and a file under seals/",
      };
    }
    if (typeof seal.content_hash !== "string" || !HEX64.test(seal.content_hash)) {
      return {
        ok: /** @type {const} */ (false),
        error: `seal ${seal.id}: content_hash must be 64 lowercase hex characters`,
      };
    }
    if (
      !Array.isArray(seal.tokens) ||
      seal.tokens.length === 0 ||
      seal.tokens.some((/** @type {any} */ t) => typeof t?.tsa_tsr_base64 !== "string")
    ) {
      return {
        ok: /** @type {const} */ (false),
        error: `seal ${seal.id}: tokens must be a non-empty list of base64 RFC 3161 responses`,
      };
    }
  }
  return { ok: /** @type {const} */ (true) };
}
