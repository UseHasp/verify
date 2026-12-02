/**
 * Orchestrator. Runs the six checks in order and returns a structured
 * result. The CLI is a thin wrapper around this function.
 *
 * Programmatic use:
 *
 *   import { parseExport, verifyExport } from "@usehasp/verify";
 *   const result = await verifyExport(parseExport(jsonText), { skipTsa: false });
 *
 * Parse with `parseExport`, not `JSON.parse`: `JSON.parse` rounds integers
 * above 2^53, and an entry whose metadata holds one then cannot be re-hashed.
 *
 * `result.ok` is the overall pass/fail. `result.checks` is the per-check
 * detail. The CLI's JSON output is a superset of this object.
 */

import { readFileSync } from "node:fs";
import { readdir, readFile, stat } from "node:fs/promises";
import { join } from "node:path";
import { parseExport } from "./canonical.js";
import { checkAnchoring } from "./checks/anchoring.js";
import { ARCHIVE_SEALS_FILENAME, checkArchiveSeals } from "./checks/archive-seals.js";
import { checkChain } from "./checks/chain.js";
import { checkKeyRevocation, earliestCoveringAnchor } from "./checks/key-revocation.js";
import {
  checkManifestFiles,
  checkManifestSignature,
  MANIFEST_FILENAME,
} from "./checks/manifest.js";
import { checkPublishedKey } from "./checks/published-key.js";
import { checkSchema } from "./checks/schema.js";
import { checkSegmentAnchoring } from "./checks/segment-anchoring.js";
import { checkSignatures } from "./checks/signature.js";
import { checkTsa } from "./checks/tsa.js";
import { readZip } from "./zip.js";

export { parseExport } from "./canonical.js";
export { isStreamPartitionPath, parseStreamPartition, verifyStreamPartitions } from "./stream.js";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

export const VERSION = pkg.version;
export const SCHEMA_VERSION = "1.0";

/**
 * @typedef {Object} VerifyOptions
 * @property {boolean} [skipTsa] skip the RFC 3161 TSA anchor check
 * @property {string} [caFile] trust this local PEM file as the TSA CA instead of the bundled FreeTSA root
 * @property {boolean} [allowUntrustedTsa] fall back to fetching each anchor's own `tsa_cacert_url` (export-supplied, untrusted) instead of the bundled FreeTSA root — opt-in only
 * @property {typeof fetch} [fetcher] inject a fetch implementation (testing)
 * @property {string} [opensslPath] override the `openssl` binary path
 * @property {string} [expectedKey] PEM of the independently-published key (offline trust root)
 * @property {string} [keysFile] local published-keys document to establish the trust root (offline)
 * @property {string} [keysBaseUrl] base URL for the `/trust/keys` endpoint (default app.usehasp.com)
 * @property {boolean} [allowUnanchored] accept an export with zero TSA anchors (pass-with-warning) instead of failing the anchoring check
 * @property {number} [maxAnchorLagHours] fail when any attested entry was first time-attested more than this many hours after its created_at. Unset: a lag over 48 hours is reported in `late_anchoring` but does not fail.
 */

// A TSA token's genTime is allowed to precede its bound entry's created_at by
// up to this much before the export is treated as backdated. Covers ordinary
// clock skew between the platform host and the TSA, not a deliberate forgery.
const BACKDATING_SKEW_MS = 5 * 60 * 1000;

// The platform anchors every chain daily and alarms when an entry stays
// un-anchored past 48 hours. An entry first time-attested later than that was
// either written during an anchoring gap or — the case worth a reader's
// attention — written after the fact and anchored when it was written. The
// token cannot tell the two apart; it only proves the entry existed by its
// genTime. So a longer lag is reported, never silently accepted.
const LATE_ANCHOR_NOTICE_HOURS = 48;

/**
 * @typedef {{ran: false}
 *   | {ran: false, skipped: true}
 *   | ({ran: true, ok: true} & Record<string, unknown>)
 *   | {ran: true, ok: false, error: string}} CheckResult
 *
 * @typedef {{ran: false}
 *   | ({ran: true} & import("./checks/anchoring.js").AnchoringResult)} AnchoringCheckResult
 *
 * @typedef {Object} VerifyResult
 * @property {boolean} ok overall pass/fail
 * @property {{schema: CheckResult, chain: CheckResult, publishedKey: CheckResult, signatures: CheckResult, anchoring: AnchoringCheckResult, tsa: CheckResult, keyRevocation: CheckResult, manifest: CheckResult, archiveSeals: CheckResult}} checks `manifest` runs only for a whole export (verifyExportPackage); for a bare audit-export.json it stays `{ran: false}`; `archiveSeals` runs only for a restore of archived history (a package with archive-seals.json)
 * @property {string | null} lineage_reset_at ISO timestamp when this org's chain lineage was force-reset (a prefix was truncated outside retention maintenance); null when the lineage is intact. When set, everything that verifies does so only for the post-reset history — pre-reset entries are absent and unverifiable.
 * @property {{threshold_hours: number, entries: number, first_seq: number, max_lag_hours: number} | null} late_anchoring set when entries were first time-attested more than the threshold after their created_at: how many, the first such seq, and the longest lag. A token proves an entry existed BY its genTime, not AT its created_at — a long lag means the claimed dates rest on the signer alone for that stretch. Null when every attested entry was anchored promptly, or when the TSA check was skipped.
 * @property {string | null} fold_base the retained chain's fold base (`verification.fold_base` / `.segment_fold_base`) when a retention purge removed a prefix ahead of this export's window; null when the export is fold-complete from genesis. Never fails verification — a lawful purge is expected — but is surfaced loudly: the purged prefix's own history is not attested by this export.
 */

/**
 * @param {unknown} data parsed audit-export JSON
 * @param {VerifyOptions} [opts]
 * @returns {Promise<VerifyResult>}
 */
export async function verifyExport(data, opts = {}) {
  /** @type {VerifyResult} */
  const out = {
    ok: false,
    checks: {
      schema: { ran: false },
      chain: { ran: false },
      publishedKey: { ran: false },
      signatures: { ran: false },
      anchoring: { ran: false },
      tsa: { ran: false },
      keyRevocation: { ran: false },
      manifest: { ran: false },
      archiveSeals: { ran: false },
    },
    lineage_reset_at: null,
    late_anchoring: null,
    fold_base: null,
  };

  const schemaResult = checkSchema(data);
  out.checks.schema = { ran: true, ...schemaResult };
  if (!schemaResult.ok) return out;

  // Schema check passed — the export has the shape downstream checks expect.
  const validated = /** @type {any} */ (data);
  const isSegment = validated.variant === "customer_segment";

  // Surface a lineage reset as a first-class notice. It never fails
  // verification — the retained rows verify normally — but it means this
  // export represents only history since the reset; anything before it was
  // truncated outside retention maintenance and is unverifiable here.
  out.lineage_reset_at = validated.verification?.lineage_reset_at ?? null;

  // Surface a retention-purged prefix as a first-class notice, symmetrical to
  // lineage_reset_at above. Unlike a lineage reset, this is the LAWFUL path —
  // fold_base is the platform's own record of the fold state over the rows it
  // purged under normal retention — but it still means this export's history
  // doesn't start at genesis, so a reviewer should never mistake it for one
  // that does.
  out.fold_base = isSegment
    ? (validated.verification?.segment_fold_base ?? null)
    : (validated.verification?.fold_base ?? null);

  const chainResult = checkChain(validated);
  out.checks.chain = { ran: true, ...chainResult };
  if (!chainResult.ok) return out;

  // Establish the trust root: resolve the tenant's independently-published key
  // and require the embedded key to match it. Signatures are then verified
  // against this trusted key, not the one embedded in the export.
  const keyResult = await checkPublishedKey(validated, {
    fetcher: opts.fetcher,
    expectedKey: opts.expectedKey,
    keysFile: opts.keysFile,
    keysBaseUrl: opts.keysBaseUrl,
  });
  if (!keyResult.ok) {
    out.checks.publishedKey = { ran: true, ok: false, error: keyResult.error };
    return out;
  }
  // Drop the live KeyObject(s) from the serializable summary; keep the metadata.
  const isMultiKey = "publicKeys" in keyResult;
  out.checks.publishedKey = {
    ran: true,
    ok: true,
    key_id: isMultiKey ? null : keyResult.key_id,
    // Sorted for deterministic output — Object.keys() order isn't a contract
    // worth relying on for CLI/log/test comparisons across runs or engines.
    ...(isMultiKey ? { key_ids: Object.keys(keyResult.publicKeys).sort() } : {}),
    source: keyResult.source,
  };
  // normalize to one key_id -> status map regardless of
  // single- vs multi-key shape, so checkKeyRevocation() doesn't need to know
  // which envelope variant produced it.
  const keyStatuses = isMultiKey ? keyResult.statuses : { [keyResult.key_id]: keyResult.status };

  const sigResult = checkSignatures(
    validated,
    isMultiKey ? { publicKeys: keyResult.publicKeys } : { publicKey: keyResult.publicKey },
  );
  out.checks.signatures = { ran: true, ...sigResult };
  if (!sigResult.ok) return out;

  // Pure computation, no I/O — always runs, never skipped. Binds every anchor
  // to this export before the TSA check spends effort verifying tokens whose
  // anchored_data might not even be evidence for this export's history. The
  // customer-segment variant binds segment anchors (fold + Merkle inclusion)
  // instead of org fold anchors.
  const anchoringResult = isSegment
    ? checkSegmentAnchoring(validated, { allowUnanchored: opts.allowUnanchored })
    : checkAnchoring(validated, { allowUnanchored: opts.allowUnanchored });
  out.checks.anchoring = { ran: true, ...anchoringResult };
  if (!anchoringResult.ok) return out;

  // Anchor i in tsaAnchors and anchoringResult.bindings[i] are the same
  // anchor: both iterate verification.tsa_anchor_chain (or
  // segment_anchor_chain) in order. Hoisted above the skipTsa branch so both
  // the backdating check and the key-revocation check below can use them —
  // empty when TSA is skipped, which correctly fails closed for any entry
  // signed under a revoked key (no genTime, no proof it predates revocation).
  const bindings = "bindings" in anchoringResult ? anchoringResult.bindings : [];
  /** @type {Array<{genTime: string}>} */
  let tsaAnchors = [];

  if (opts.skipTsa) {
    out.checks.tsa = { ran: false, skipped: true };
  } else {
    // For the segment variant, each RFC 3161 token is over its batch's
    // Merkle ROOT (the inclusion path binds the fold state to it — already
    // verified above), so the TSA check runs against the roots.
    const tsaInput = isSegment
      ? {
          verification: {
            tsa_anchor_chain: validated.verification.segment_anchor_chain.map(
              (/** @type {any} */ a) => ({ ...a, anchored_data: a.merkle_root }),
            ),
          },
        }
      : validated;

    const tsaResult = await checkTsa(tsaInput, {
      fetcher: opts.fetcher,
      opensslPath: opts.opensslPath,
      caFile: opts.caFile,
      allowUntrustedTsa: opts.allowUntrustedTsa,
    });
    out.checks.tsa = { ran: true, ...tsaResult };
    if (!tsaResult.ok) return out;
    tsaAnchors = tsaResult.anchors;

    // Each anchor's parsed genTime must not predate the newest entry it
    // attests — a token whose timestamp is earlier than data it's supposed to
    // cover can only mean the token (or the export) was backdated.
    const backdated = findBackdatedAnchor(validated.entries, bindings, tsaAnchors);
    if (backdated) {
      out.checks.tsa = {
        ran: true,
        ok: false,
        error:
          `TSA anchor ${backdated.index} genTime (${backdated.genTime}) predates its bound entry ` +
          `seq=${backdated.entry.seq} created_at (${backdated.entry.created_at}) by more than ` +
          `${BACKDATING_SKEW_MS / 1000}s — backdated timestamp`,
      };
      return out;
    }
  }

  const maxLagHours = opts.maxAnchorLagHours;
  if (maxLagHours !== undefined && opts.skipTsa) {
    // A limit on anchor lag is a limit on token times; with the TSA check
    // skipped there are none, so the limit cannot be shown to hold.
    out.checks.tsa = {
      ran: true,
      ok: false,
      error:
        "a maximum anchor lag was requested but the TSA check is skipped — the limit cannot be enforced without token times",
    };
    return out;
  }
  const late = findLateAnchoring(
    validated.entries,
    bindings,
    tsaAnchors,
    maxLagHours ?? LATE_ANCHOR_NOTICE_HOURS,
  );
  out.late_anchoring = late;
  if (late && maxLagHours !== undefined) {
    out.checks.tsa = {
      ran: true,
      ok: false,
      error:
        `${late.entries} entr${late.entries === 1 ? "y was" : "ies were"} first time-attested more than ` +
        `${maxLagHours}h after created_at (first: seq=${late.first_seq}, longest lag ` +
        `${late.max_lag_hours}h) — exceeds the allowed anchor lag`,
    };
    return out;
  }

  // a signature under a revoked key fails verification
  // unless a covering anchor's genTime precedes the revocation — reuses the
  // same anchor-binding (`bindings`) and TSA genTime (`tsaAnchors`) data the
  // backdating check above just used.
  const revocationResult = checkKeyRevocation(validated, { keyStatuses, bindings, tsaAnchors });
  out.checks.keyRevocation = { ran: true, ...revocationResult };
  if (!revocationResult.ok) return out;

  out.ok = true;
  return out;
}

/**
 * Entries whose earliest covering anchor was issued more than
 * `thresholdHours` after the entry's own created_at.
 *
 * @param {any[]} entries
 * @param {Array<{index: number, algo: string, bound_seq: number}>} bindings
 * @param {Array<{genTime: string}>} anchors
 * @param {number} thresholdHours
 * @returns {{threshold_hours: number, entries: number, first_seq: number, max_lag_hours: number} | null}
 */
function findLateAnchoring(entries, bindings, anchors, thresholdHours) {
  let count = 0;
  let firstSeq = 0;
  let maxLagMs = 0;
  for (const entry of entries) {
    const anchor = earliestCoveringAnchor(entry.seq, bindings, anchors);
    if (!anchor) continue;
    const lagMs = Date.parse(anchor.genTime) - Date.parse(entry.created_at);
    if (Number.isNaN(lagMs) || lagMs <= thresholdHours * 3_600_000) continue;
    if (count === 0) firstSeq = entry.seq;
    count++;
    if (lagMs > maxLagMs) maxLagMs = lagMs;
  }
  if (count === 0) return null;
  return {
    threshold_hours: thresholdHours,
    entries: count,
    first_seq: firstSeq,
    max_lag_hours: Math.round(maxLagMs / 360_000) / 10,
  };
}

/**
 * @param {any[]} entries
 * @param {Array<{bound_seq: number}>} bindings
 * @param {Array<{genTime: string}>} anchors
 * @returns {{index: number, genTime: string, entry: any} | null}
 */
function findBackdatedAnchor(entries, bindings, anchors) {
  for (const [i, anchor] of anchors.entries()) {
    const binding = bindings[i];
    if (!binding) continue;
    const entry = entries.find((/** @type {any} */ e) => e.seq === binding.bound_seq);
    if (!entry) continue;
    const entryMs = Date.parse(entry.created_at);
    const genTimeMs = Date.parse(anchor.genTime);
    if (Number.isNaN(entryMs) || Number.isNaN(genTimeMs)) continue;
    if (genTimeMs < entryMs - BACKDATING_SKEW_MS) {
      return { index: i, genTime: anchor.genTime, entry };
    }
  }
  return null;
}

/**
 * Read a whole signed export — the ZIP HASP delivers, or a directory it was
 * extracted into — as a map of path (with `/` separators) to bytes.
 *
 * @param {string} path a `.zip` file or a directory
 * @returns {Promise<Map<string, Buffer>>}
 */
export async function readExportPackage(path) {
  const info = await stat(path);
  if (!info.isDirectory()) return readZip(await readFile(path));

  /** @type {Map<string, Buffer>} */
  const files = new Map();
  /** @param {string} dir @param {string} prefix */
  const walk = async (dir, prefix) => {
    for (const ent of await readdir(dir, { withFileTypes: true })) {
      const rel = prefix + ent.name;
      if (ent.isDirectory()) await walk(join(dir, ent.name), `${rel}/`);
      else files.set(rel, await readFile(join(dir, ent.name)));
    }
  };
  await walk(path, "");
  return files;
}

/**
 * Verify a whole signed export: every check `verifyExport` runs on
 * `audit-export.json`, plus the signed manifest that binds every other file
 * in the ZIP (CSV, FHIR bundle, transcripts). A missing, extra or modified
 * file fails; so does a manifest whose signature does not verify against the
 * tenant's independently-published key, or whose RFC 3161 token does not
 * verify (unless `skipTsa`).
 *
 * @param {Map<string, Buffer>} files from {@link readExportPackage}
 * @param {VerifyOptions} [opts]
 * @returns {Promise<VerifyResult>}
 */
export async function verifyExportPackage(files, opts = {}) {
  /** @param {string} error */
  const fail = (error) => /** @type {CheckResult} */ ({ ran: true, ok: false, error });

  const manifestBytes = files.get(MANIFEST_FILENAME);
  const envelopeBytes = files.get("audit-export.json");
  if (!manifestBytes || !envelopeBytes) {
    const out = await verifyExport(null, opts);
    out.checks.manifest = fail(
      `not a signed export package: ${!manifestBytes ? MANIFEST_FILENAME : "audit-export.json"} is missing`,
    );
    return out;
  }

  let manifest;
  try {
    manifest = JSON.parse(manifestBytes.toString("utf8"));
  } catch (err) {
    const out = await verifyExport(null, opts);
    out.checks.manifest = fail(`${MANIFEST_FILENAME} is not valid JSON: ${errMessage(err)}`);
    return out;
  }

  const filesResult = checkManifestFiles(manifest, files);
  let envelope;
  try {
    envelope = parseExport(envelopeBytes.toString("utf8"));
  } catch (err) {
    envelope = null;
    if (filesResult.ok) {
      const out = await verifyExport(null, opts);
      out.checks.manifest = fail(`audit-export.json is not valid JSON: ${errMessage(err)}`);
      return out;
    }
  }

  // A restore of archived history (an Enterprise contract's extended
  // retention) carries its sealed objects. The entries in it sit in a part of
  // the chain no chain anchor reaches, so each seal's own timestamp is their
  // evidence of existence: the ordinary anchoring check is told to accept
  // their absence, and the seals are verified below in its place.
  const hasArchiveSeals = files.has(ARCHIVE_SEALS_FILENAME);
  const out = await verifyExport(
    envelope,
    hasArchiveSeals ? { ...opts, allowUnanchored: true } : opts,
  );
  if (!filesResult.ok) {
    out.ok = false;
    out.checks.manifest = fail(filesResult.error);
    return out;
  }
  const m = filesResult.manifest;

  const tenantId = /** @type {any} */ (envelope)?.export?.tenant_id;
  if (m.tenant_id !== tenantId) {
    out.ok = false;
    out.checks.manifest = fail(
      `manifest is for tenant ${JSON.stringify(m.tenant_id)}, not the export's tenant ${JSON.stringify(tenantId ?? null)}`,
    );
    return out;
  }

  // The manifest's key is resolved exactly as an entry key is: from the
  // tenant's independently-published keys, never trusting the embedded PEM.
  const keyResult = await checkPublishedKey(
    {
      export: { tenant_id: m.tenant_id },
      verification: { public_key_pem: m.signature.public_key_pem, key_id: m.signature.key_id },
    },
    {
      fetcher: opts.fetcher,
      expectedKey: opts.expectedKey,
      keysFile: opts.keysFile,
      keysBaseUrl: opts.keysBaseUrl,
    },
  );
  // A single key_id and no keys[] always resolve through the single-key path.
  if (!keyResult.ok || !("publicKey" in keyResult)) {
    out.ok = false;
    out.checks.manifest = fail(
      `manifest key: ${keyResult.ok ? "not a single published key" : keyResult.error}`,
    );
    return out;
  }

  const sigResult = checkManifestSignature(m, keyResult.publicKey);
  if (!sigResult.ok) {
    out.ok = false;
    out.checks.manifest = fail(sigResult.error);
    return out;
  }

  /** @type {string | null} */
  let genTime = null;
  if (!opts.skipTsa) {
    const tsaResult = await checkTsa(
      { verification: { tsa_anchor_chain: [m.tsa_anchor] } },
      {
        fetcher: opts.fetcher,
        opensslPath: opts.opensslPath,
        caFile: opts.caFile,
        allowUntrustedTsa: opts.allowUntrustedTsa,
      },
    );
    if (!tsaResult.ok) {
      out.ok = false;
      out.checks.manifest = fail(`manifest TSA anchor: ${tsaResult.error}`);
      return out;
    }
    genTime = tsaResult.anchors[0]?.genTime ?? null;
  }

  // A manifest signed under a key revoked later is still evidence only if its
  // timestamp proves it was signed before the revocation.
  if (keyResult.status.status === "revoked") {
    const revokedAt = Date.parse(keyResult.status.revoked_at ?? "");
    if (genTime === null || Number.isNaN(revokedAt) || !(Date.parse(genTime) < revokedAt)) {
      out.ok = false;
      out.checks.manifest = fail(
        `manifest was signed under key ${m.signature.key_id}, revoked at ${keyResult.status.revoked_at}, ` +
          "and no verified timestamp proves it was signed before the revocation",
      );
      return out;
    }
  }

  out.checks.manifest = {
    ran: true,
    ok: true,
    files: filesResult.count,
    key_id: m.signature.key_id,
    genTime,
  };

  if (hasArchiveSeals) {
    const sealsResult = await checkArchiveSeals(envelope, files, opts);
    out.checks.archiveSeals = { ran: true, ...sealsResult };
    if (!sealsResult.ok) out.ok = false;
  }
  return out;
}

/** @param {unknown} err */
function errMessage(err) {
  return err instanceof Error ? err.message : String(err);
}
