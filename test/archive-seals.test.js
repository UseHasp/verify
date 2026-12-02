/**
 * Restored archive seals: the sealed objects an extended-retention restore
 * ships, and the RFC 3161 token chain over each. Tokens are real, minted by a
 * throwaway openssl TSA, and verified with real `openssl ts -verify`; the test
 * trusts that TSA's root through `caFile`, never the bundled roots.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { checkArchiveSeals, renewalDigest } from "../src/checks/archive-seals.js";
import { checkTsa } from "../src/checks/tsa.js";

let tmp = "";
/** @type {{root: string, mint: (digest: string, signer: "a" | "b") => string}} */
let tsa;

function sh(args) {
  return execFileSync("openssl", args, {
    cwd: tmp,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

beforeAll(() => {
  tmp = mkdtempSync(resolve(tmpdir(), "hasp-seal-test-"));
  sh(["genrsa", "-out", "root-key.pem", "2048"]);
  sh([
    "req",
    "-x509",
    "-new",
    "-key",
    "root-key.pem",
    "-sha256",
    "-days",
    "3650",
    "-out",
    "root.pem",
    "-subj",
    "/CN=Seal Test Root",
  ]);
  writeFileSync(
    resolve(tmp, "ext.cnf"),
    "extendedKeyUsage=critical,timeStamping\nbasicConstraints=critical,CA:false\n",
  );

  for (const signer of ["a", "b"]) {
    sh(["genrsa", "-out", `${signer}-key.pem`, "2048"]);
    sh([
      "req",
      "-new",
      "-key",
      `${signer}-key.pem`,
      "-out",
      `${signer}.csr`,
      "-subj",
      `/CN=Seal Test TSA ${signer}`,
    ]);
    sh([
      "x509",
      "-req",
      "-in",
      `${signer}.csr`,
      "-CA",
      "root.pem",
      "-CAkey",
      "root-key.pem",
      "-CAcreateserial",
      "-out",
      `${signer}-cert.pem`,
      "-days",
      "3650",
      "-sha256",
      "-extfile",
      "ext.cnf",
    ]);
    writeFileSync(resolve(tmp, `${signer}-serial.txt`), "01\n");
    writeFileSync(
      resolve(tmp, `${signer}.cnf`),
      [
        "[ tsa ]",
        "default_tsa = c",
        "",
        "[ c ]",
        `serial = ${signer}-serial.txt`,
        `signer_cert = ${signer}-cert.pem`,
        `certs = ${signer}-cert.pem`,
        `signer_key = ${signer}-key.pem`,
        "signer_digest = sha256",
        "default_policy = 1.2.3.4.1",
        "digests = sha256",
        "accuracy = secs:1",
        "clock_precision_digits = 0",
        "ordering = yes",
        "tsa_name = no",
        "ess_cert_id_chain = no",
        "ess_cert_id_alg = sha256",
        "",
      ].join("\n"),
    );
  }

  let n = 0;
  tsa = {
    root: resolve(tmp, "root.pem"),
    mint(digest, signer) {
      n += 1;
      sh(["ts", "-query", "-digest", digest, "-sha256", "-cert", "-out", `q${n}.tsq`]);
      sh([
        "ts",
        "-reply",
        "-config",
        `${signer}.cnf`,
        "-queryfile",
        `q${n}.tsq`,
        "-out",
        `r${n}.tsr`,
      ]);
      return readFileSync(resolve(tmp, `r${n}.tsr`)).toString("base64");
    },
  };
});

afterAll(() => rmSync(tmp, { recursive: true, force: true }));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** @param {string} id @param {string} createdAt */
function entry(id, createdAt, hash, prev) {
  return {
    seq: 1,
    id,
    org_id: "org1",
    action: "test.sealed",
    created_at: createdAt,
    prev_hash: prev,
    hash,
    signature: `ed25519:${hash}`,
  };
}

/** One sealed object holding two entries, and the package files around it. */
function package_(renewalCount = 0) {
  const sealed = {
    schema_version: "1.0",
    export: { tenant_id: "org1", entry_count: 2 },
    verification: {},
    entries: [
      entry("01A", "2018-01-01T00:00:00+00:00", "a".repeat(64), null),
      entry("01B", "2018-01-02T00:00:00+00:00", "b".repeat(64), "a".repeat(64)),
    ],
  };
  const bytes = Buffer.from(JSON.stringify(sealed));
  const contentHash = createHash("sha256").update(bytes).digest("hex");
  const tokens = [{ tsa_tsr_base64: tsa.mint(contentHash, "a") }];
  return { sealed, bytes, contentHash, tokens, renewalCount };
}

async function renew(p) {
  await sleep(1100);
  p.tokens.push({
    tsa_tsr_base64: tsa.mint(renewalDigest(p.contentHash, p.tokens, p.tokens.length), "b"),
  });
}

function files(p, { list } = {}) {
  const seal = { id: "S1", file: "seals/S1.json", content_hash: p.contentHash, tokens: p.tokens };
  return new Map([
    ["archive-seals.json", Buffer.from(JSON.stringify(list ?? { version: "1.0", seals: [seal] }))],
    ["seals/S1.json", p.bytes],
  ]);
}

const exported = (p, ...ids) => ({
  entries: p.sealed.entries.filter((e) => ids.includes(e.id)).map((e, i) => ({ ...e, seq: i + 1 })),
});

describe("checkArchiveSeals", () => {
  it("accepts the entries of a sealed object whose content hash is timestamped", async () => {
    const p = package_();
    const r = await checkArchiveSeals(exported(p, "01A", "01B"), files(p), { caFile: tsa.root });
    expect(r).toMatchObject({ ok: true, seals: 1, entries: 2 });
    expect(r.attested[0].renewals).toBe(0);
  });

  it("accepts a range of a seal: the export may hold fewer entries than the object", async () => {
    const p = package_();
    const r = await checkArchiveSeals(exported(p, "01B"), files(p), { caFile: tsa.root });
    expect(r.ok).toBe(true);
  });

  it("accepts a chain of renewed tokens, each over the previous token and the content hash", async () => {
    const p = package_();
    await renew(p);
    await renew(p);
    const r = await checkArchiveSeals(exported(p, "01A", "01B"), files(p), { caFile: tsa.root });
    expect(r).toMatchObject({ ok: true });
    expect(r.attested[0].renewals).toBe(2);
  });

  it("rejects a renewal that does not commit to the previous token", async () => {
    const p = package_();
    await sleep(1100);
    // A token over the bare content hash again is not a renewal of anything.
    p.tokens.push({ tsa_tsr_base64: tsa.mint(p.contentHash, "b") });
    const r = await checkArchiveSeals(exported(p, "01A"), files(p), { caFile: tsa.root });
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/seal S1/);
  });

  it("rejects a seal object altered after it was timestamped", async () => {
    const p = package_();
    const altered = structuredClone(p);
    altered.bytes = Buffer.from(
      JSON.stringify({
        ...p.sealed,
        entries: [{ ...p.sealed.entries[0], action: "test.forged" }, p.sealed.entries[1]],
      }),
    );
    const r = await checkArchiveSeals(exported(p, "01A", "01B"), files(altered), {
      caFile: tsa.root,
    });
    expect(r).toMatchObject({ ok: false });
    expect(r.error).toMatch(/hashes to/);
  });

  it("rejects an exported entry that is not in any listed seal", async () => {
    const p = package_();
    const r = await checkArchiveSeals(
      { entries: [{ ...p.sealed.entries[0], id: "01Z", seq: 1 }] },
      files(p),
      { caFile: tsa.root },
    );
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/in no listed seal/);
  });

  it("rejects an exported entry changed from the one sealed", async () => {
    const p = package_();
    const e = exported(p, "01A", "01B");
    e.entries[1] = { ...e.entries[1], action: "test.rewritten" };
    const r = await checkArchiveSeals(e, files(p), { caFile: tsa.root });
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/differs from the entry sealed/);
  });

  it("rejects a seal timestamped before an entry it holds", async () => {
    const p = package_();
    p.sealed.entries[1].created_at = "2999-01-01T00:00:00+00:00";
    p.bytes = Buffer.from(JSON.stringify(p.sealed));
    p.contentHash = createHash("sha256").update(p.bytes).digest("hex");
    p.tokens = [{ tsa_tsr_base64: tsa.mint(p.contentHash, "a") }];
    const r = await checkArchiveSeals(exported(p, "01A", "01B"), files(p), { caFile: tsa.root });
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/backdated/);
  });

  it("rejects a token from an authority the caller does not trust", async () => {
    const p = package_();
    const forged = resolve(tmp, "other-root.pem");
    sh([
      "req",
      "-x509",
      "-new",
      "-key",
      "root-key.pem",
      "-sha256",
      "-days",
      "3650",
      "-out",
      forged,
      "-subj",
      "/CN=Another Root",
    ]);
    const r = await checkArchiveSeals(exported(p, "01A"), files(p), { caFile: forged });
    expect(r.ok).toBe(false);
  });

  it("skips timestamps on request and says so", async () => {
    const p = package_();
    const r = await checkArchiveSeals(exported(p, "01A"), files(p), { skipTsa: true });
    expect(r).toMatchObject({ ok: true, attested: null });
  });

  it("rejects a package whose seal list is not a list of seals", async () => {
    const p = package_();
    const r = await checkArchiveSeals(
      exported(p, "01A"),
      files(p, { list: { version: "1.0", seals: [] } }),
      { caFile: tsa.root },
    );
    expect(r.ok).toBe(false);
  });
});

describe("a token is valid for the chain only if its certificate was valid when its successor was issued", () => {
  it("checkTsa validates at the moment asked for", async () => {
    const p = package_();
    const base = {
      tsa_url: "",
      tsa_cacert_url: "",
      tsa_tsr_base64: p.tokens[0].tsa_tsr_base64,
      anchored_data: p.contentHash,
    };
    const now = Math.floor(Date.now() / 1000);

    const inTenYears = await checkTsa(
      {
        verification: {
          tsa_anchor_chain: [{ ...base, verify_at: now + 3650 * 86400 + 86400 * 30 }],
        },
      },
      { caFile: tsa.root },
    );
    expect(inTenYears.ok).toBe(false);

    const today = await checkTsa(
      { verification: { tsa_anchor_chain: [{ ...base, verify_at: now }] } },
      { caFile: tsa.root },
    );
    expect(today.ok).toBe(true);
  });
});

describe("a malformed or relabelled package fails cleanly", () => {
  it("fails, not throws, on a null entry", async () => {
    const p = package_();
    const r = await checkArchiveSeals({ entries: [null] }, files(p), { skipTsa: true });
    expect(r.ok).toBe(false);
  });

  it("fails on an exported entry whose created_at cannot be read", async () => {
    const p = package_();
    const e = exported(p, "01A");
    e.entries[0] = { ...e.entries[0], created_at: "not a time" };
    const r = await checkArchiveSeals(e, files(p), { skipTsa: true });
    expect(r.ok).toBe(false);
  });

  it("fails on an entry vouched for by a different key than its sealed object names", async () => {
    const p = package_();
    p.sealed.verification = { key_id: "KEY-A" };
    p.bytes = Buffer.from(JSON.stringify(p.sealed));
    p.contentHash = createHash("sha256").update(p.bytes).digest("hex");
    p.tokens = [{ tsa_tsr_base64: tsa.mint(p.contentHash, "a") }];
    const e = exported(p, "01A");
    e.entries[0] = { ...e.entries[0], key_id: "KEY-B" };
    const r = await checkArchiveSeals(e, files(p), { caFile: tsa.root });
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/names key KEY-B/);
  });
});
