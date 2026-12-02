/**
 * Audit stream partitions.
 *
 * Audit delivery to object storage writes one gzipped JSON Lines object per
 * hour (`{prefix}/audit/{org}/{yyyy}/{mm}/{dd}/{hh}.jsonl.gz`). Each line is
 * an OCSF event whose `unmapped.hasp_event` is the original audit event,
 * sealed: its `integrity_hash`, `previous_hash`, Ed25519 `signature` and
 * `signing_key_id`.
 *
 * What a partition proves, and what it does not:
 *   - every event's signature verifies under the tenant's independently
 *     published key (the same trust root as an export: --keys-file, or
 *     /trust/keys/{tenant}), so no event was altered or forged after it was
 *     signed;
 *   - the events link: each `previous_hash` is the `integrity_hash` before
 *     it, across every partition passed in order, so none was dropped,
 *     reordered or inserted between the first and the last;
 *   - a partition carries no RFC 3161 token, so it proves no time, and a
 *     signature under a revoked key fails closed (there is no anchor to show
 *     it predates the revocation);
 *   - a stream event is the API shape, not the canonical record, so the
 *     content hash itself is not recomputed. A signed export is the full
 *     proof of a range; a partition proves what it carries was signed by the
 *     tenant and is a contiguous piece of its chain.
 *
 * Delivery is at-least-once, so the same event can appear twice. Identical
 * copies collapse to one; two different events under one id fail.
 */
import { createPublicKey, verify as edVerify } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { gunzipSync } from "node:zlib";
import { resolveTrustedKey } from "./checks/published-key.js";

const EVENT_ID = /^evt_[0-9a-hjkmnp-tv-z]{26}$/i;
const HASH = /^[0-9a-f]{64}$/;
const BASE64 = /^[A-Za-z0-9+/]+=*$/;

/**
 * @typedef {{name: string, line: number, tenant: string | null, event: any}} StreamRow
 * @typedef {import("./verify.js").CheckResult} StreamCheck
 * @typedef {{
 *   ok: boolean,
 *   kind: "stream",
 *   tenant_id: string | null,
 *   events: number,
 *   duplicates: number,
 *   first_event_id: string | null,
 *   last_event_id: string | null,
 *   checks: {schema: StreamCheck, tenant: StreamCheck, chain: StreamCheck, publishedKey: StreamCheck, signatures: StreamCheck},
 *   unchecked_revocation: string[],
 * }} StreamVerifyResult
 */

/** @param {string} path */
export function isStreamPartitionPath(path) {
  return /\.jsonl(\.gz)?$/i.test(path);
}

/**
 * Parse one partition (gzipped or plain JSON Lines) into rows.
 * @param {Buffer} bytes
 * @param {string} name used in error messages
 * @returns {StreamRow[]}
 */
export function parseStreamPartition(bytes, name) {
  const text =
    bytes[0] === 0x1f && bytes[1] === 0x8b
      ? gunzipSync(bytes).toString("utf8")
      : bytes.toString("utf8");
  /** @type {StreamRow[]} */
  const rows = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim() === "") continue;
    let row;
    try {
      row = JSON.parse(lines[i]);
    } catch {
      throw new Error(`${name} line ${i + 1} is not valid JSON`);
    }
    rows.push({
      name,
      line: i + 1,
      tenant: row?.metadata?.tenant_uid ?? row?.unmapped?.hasp_batch?.org_id ?? null,
      event: row?.unmapped?.hasp_event ?? null,
    });
  }
  return rows;
}

/**
 * Verify partitions given in chain order (oldest first).
 * @param {Array<{name: string, bytes: Buffer}>} partitions
 * @param {import("./checks/published-key.js").PublishedKeyOptions} [opts]
 * @returns {Promise<StreamVerifyResult>}
 */
export async function verifyStreamPartitions(partitions, opts = {}) {
  /** @type {StreamVerifyResult} */
  const result = {
    ok: false,
    kind: "stream",
    tenant_id: null,
    events: 0,
    duplicates: 0,
    first_event_id: null,
    last_event_id: null,
    checks: {
      schema: { ran: false },
      tenant: { ran: false },
      chain: { ran: false },
      publishedKey: { ran: false },
      signatures: { ran: false },
    },
    unchecked_revocation: [],
  };
  const c = result.checks;

  /** @type {StreamRow[]} */
  let rows = [];
  try {
    for (const p of partitions) rows.push(...parseStreamPartition(p.bytes, p.name));
  } catch (err) {
    c.schema = { ran: true, ok: false, error: errMessage(err) };
    return result;
  }

  const schema = checkSchema(rows);
  c.schema = schema;
  if (!schema.ok) return result;

  const tenants = [...new Set(rows.map((r) => r.tenant))];
  if (tenants.length !== 1 || typeof tenants[0] !== "string") {
    c.tenant = {
      ran: true,
      ok: false,
      error: `partitions must hold one tenant's chain; found ${JSON.stringify(tenants)}`,
    };
    return result;
  }
  const tenantId = tenants[0];
  result.tenant_id = tenantId;
  c.tenant = { ran: true, ok: true, tenant_id: tenantId };

  const seen = new Map();
  /** @type {StreamRow[]} */
  const unique = [];
  for (const row of rows) {
    const prior = seen.get(row.event.id);
    if (prior === undefined) {
      seen.set(row.event.id, row);
      unique.push(row);
    } else if (isDeepStrictEqual(prior.event, row.event)) {
      result.duplicates++;
    } else {
      c.chain = {
        ran: true,
        ok: false,
        error: `${row.event.id} appears twice with different contents (${at(prior)} and ${at(row)})`,
      };
      return result;
    }
  }
  rows = unique;
  result.events = rows.length;
  result.first_event_id = rows[0]?.event.id ?? null;
  result.last_event_id = rows[rows.length - 1]?.event.id ?? null;

  c.chain = { ran: true, ok: true, count: rows.length };
  for (let i = 1; i < rows.length; i++) {
    if (rows[i].event.previous_hash !== rows[i - 1].event.integrity_hash) {
      c.chain = {
        ran: true,
        ok: false,
        error:
          `chain broken between ${rows[i - 1].event.id} (${at(rows[i - 1])}) and ${rows[i].event.id} (${at(rows[i])}): ` +
          "previous_hash does not match — an event is missing, or a partition was left out or passed out of order",
      };
      return result;
    }
  }

  /** @type {Map<string, {key: import("node:crypto").KeyObject, status?: string, revoked_at?: string | null}>} */
  const keys = new Map();
  for (const keyId of new Set(rows.map((r) => r.event.signing_key_id))) {
    const resolved = await resolveTrustedKey({ export: { tenant_id: tenantId } }, keyId, opts);
    if (!resolved.ok) {
      c.publishedKey = { ran: true, ok: false, error: resolved.error };
      return result;
    }
    let key;
    try {
      key = createPublicKey(resolved.pem);
    } catch (err) {
      c.publishedKey = {
        ran: true,
        ok: false,
        error: `published key ${keyId} is not a valid public key: ${errMessage(err)}`,
      };
      return result;
    }
    if (key.asymmetricKeyType !== "ed25519") {
      c.publishedKey = {
        ran: true,
        ok: false,
        error: `published key ${keyId} is ${key.asymmetricKeyType ?? "unknown"}, expected ed25519`,
      };
      return result;
    }
    keys.set(keyId, { key, status: resolved.status, revoked_at: resolved.revoked_at });
    if (resolved.status === undefined) result.unchecked_revocation.push(keyId);
  }
  c.publishedKey = { ran: true, ok: true, key_ids: [...keys.keys()] };

  for (const row of rows) {
    const { event } = row;
    const trusted =
      /** @type {{key: import("node:crypto").KeyObject, status?: string, revoked_at?: string | null}} */ (
        keys.get(event.signing_key_id)
      );
    if (trusted.status === "revoked") {
      c.signatures = {
        ran: true,
        ok: false,
        error: `${event.id} is signed under key ${event.signing_key_id}, revoked at ${trusted.revoked_at}; a partition carries no timestamp to prove the signature predates the revocation`,
      };
      return result;
    }
    const rawSig = event.signature.slice("ed25519:".length);
    const sig = BASE64.test(rawSig) ? Buffer.from(rawSig, "base64") : null;
    if (
      sig === null ||
      sig.length !== 64 ||
      !edVerify(null, Buffer.from(event.integrity_hash, "utf8"), trusted.key, sig)
    ) {
      c.signatures = {
        ran: true,
        ok: false,
        error: `signature invalid for ${event.id} (${at(row)})`,
      };
      return result;
    }
  }
  c.signatures = { ran: true, ok: true, count: rows.length };

  result.ok = true;
  return result;
}

/**
 * @param {StreamRow[]} rows
 * @returns {{ran: true, ok: true, count: number} | {ran: true, ok: false, error: string}}
 */
function checkSchema(rows) {
  if (rows.length === 0) return { ran: true, ok: false, error: "no events in the partitions" };
  for (const row of rows) {
    const e = row.event;
    const where = at(row);
    if (e === null || typeof e !== "object") {
      return {
        ran: true,
        ok: false,
        error: `${where} has no unmapped.hasp_event (not an audit stream partition)`,
      };
    }
    if (typeof e.id !== "string" || !EVENT_ID.test(e.id)) {
      return {
        ran: true,
        ok: false,
        error: `${where} has no valid event id (a test event is not part of a partition)`,
      };
    }
    if (typeof e.integrity_hash !== "string" || !HASH.test(e.integrity_hash)) {
      return { ran: true, ok: false, error: `${e.id} has no valid integrity_hash` };
    }
    if (
      e.previous_hash !== null &&
      (typeof e.previous_hash !== "string" || !HASH.test(e.previous_hash))
    ) {
      return { ran: true, ok: false, error: `${e.id} has an invalid previous_hash` };
    }
    if (typeof e.signature !== "string" || !e.signature.startsWith("ed25519:")) {
      return {
        ran: true,
        ok: false,
        error: `${e.id} is not signed (signature must be "ed25519:<base64>")`,
      };
    }
    if (typeof e.signing_key_id !== "string" || e.signing_key_id === "") {
      return { ran: true, ok: false, error: `${e.id} names no signing_key_id` };
    }
  }
  return { ran: true, ok: true, count: rows.length };
}

/** @param {StreamRow} row */
function at(row) {
  return `${row.name} line ${row.line}`;
}

/** @param {unknown} err */
function errMessage(err) {
  return err instanceof Error ? err.message : String(err);
}
