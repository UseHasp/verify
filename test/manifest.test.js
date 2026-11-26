/**
 * The signed export manifest binds every file in a signed audit export ZIP.
 *
 * The envelope (audit-export.json) signs each audit entry, but the CSV, the
 * FHIR bundle and the AI transcripts beside it are what a SIEM ingests and an
 * eDiscovery reviewer reads. Without the manifest, any of them could be
 * altered, added or removed and every check would still pass. These tests pin
 * that each such change fails, that an untouched export passes, and that a
 * manifest signature can be neither forged with another key nor confused with
 * an entry signature.
 *
 * `valid-export.zip` is the published sample export package, minted by the
 * real platform emitter alongside the published sample JSON.
 */
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  checkManifestFiles,
  checkManifestSignature,
  MANIFEST_DOMAIN,
  manifestDigest,
} from "../src/checks/manifest.js";
import { checkSignatures } from "../src/checks/signature.js";
import { readExportPackage, verifyExportPackage } from "../src/verify.js";
import { readZip } from "../src/zip.js";

const here = dirname(fileURLToPath(import.meta.url));
const FIXTURES = resolve(here, "fixtures");
const ZIP = resolve(FIXTURES, "valid-export.zip");
const KEYS = resolve(FIXTURES, "published-keys.json");
const CLI = resolve(here, "..", "src", "cli.js");
const OPTS = { skipTsa: true, keysFile: KEYS };

/** @returns {Promise<Map<string, Buffer>>} */
async function sample() {
  return readZip(await readFile(ZIP));
}

/** @param {Map<string, Buffer>} files */
function manifestOf(files) {
  return JSON.parse(/** @type {Buffer} */ (files.get("manifest.json")).toString("utf8"));
}

/** @param {Map<string, Buffer>} files @param {any} manifest */
function withManifest(files, manifest) {
  const out = new Map(files);
  out.set("manifest.json", Buffer.from(JSON.stringify(manifest)));
  return out;
}

/** @param {Buffer} b */
const sha256 = (b) => createHash("sha256").update(b).digest("hex");

const tmpDirs = /** @type {string[]} */ ([]);
afterEach(async () => {
  for (const d of tmpDirs.splice(0)) await rm(d, { recursive: true, force: true });
});

/** @param {Map<string, Buffer>} files */
async function writeDir(files) {
  const dir = await mkdtemp(join(tmpdir(), "hasp-manifest-"));
  tmpDirs.push(dir);
  for (const [name, bytes] of files) {
    await mkdir(dirname(join(dir, name)), { recursive: true });
    await writeFile(join(dir, name), bytes);
  }
  return dir;
}

describe("committed sample package", () => {
  it("lists every side file the platform ships beside the envelope", async () => {
    const files = await sample();
    const paths = manifestOf(files).files.map((/** @type {any} */ f) => f.path);
    expect(paths).toEqual([
      "ai-transcripts/index.json",
      "audit-export.json",
      "audit-log.csv",
      "fhir-r4/audit-bundle.json",
    ]);
  });

  it("verifies untouched, as a ZIP and as an extracted directory", async () => {
    const zipResult = await verifyExportPackage(await sample(), OPTS);
    expect(zipResult.ok).toBe(true);
    expect(zipResult.checks.manifest).toMatchObject({ ran: true, ok: true, files: 4 });

    const dirResult = await verifyExportPackage(
      await readExportPackage(await writeDir(await sample())),
      OPTS,
    );
    expect(dirResult.ok).toBe(true);
  });

  it("carries the same envelope as the published sample JSON", async () => {
    const files = await sample();
    const fromZip = JSON.parse(/** @type {Buffer} */ (files.get("audit-export.json")).toString());
    const published = JSON.parse(await readFile(resolve(FIXTURES, "valid.json"), "utf8"));
    expect(fromZip).toEqual(published);
  });
});

describe("tampering with a side file fails", () => {
  for (const path of ["ai-transcripts/index.json", "fhir-r4/audit-bundle.json", "audit-log.csv"]) {
    it(`a modified ${path}`, async () => {
      const files = await sample();
      files.set(path, Buffer.concat([/** @type {Buffer} */ (files.get(path)), Buffer.from(" ")]));
      const r = await verifyExportPackage(files, OPTS);
      expect(r.ok).toBe(false);
      expect(r.checks.manifest).toMatchObject({ ok: false });
      expect(/** @type {any} */ (r.checks.manifest).error).toContain(path);
    });
  }

  it("a modified transcript, even when the extracted directory is what gets verified", async () => {
    const files = await sample();
    const dir = await writeDir(files);
    await writeFile(join(dir, "ai-transcripts", "index.json"), '[{"conversation_id":"forged"}]');
    const r = await verifyExportPackage(await readExportPackage(dir), OPTS);
    expect(r.ok).toBe(false);
  });

  it("a modified file whose new hash is written into the manifest (digest no longer matches)", async () => {
    const files = await sample();
    const forged = Buffer.from("Date,Action\n");
    files.set("audit-log.csv", forged);
    const m = manifestOf(files);
    const entry = m.files.find((/** @type {any} */ f) => f.path === "audit-log.csv");
    entry.sha256 = sha256(forged);
    entry.bytes = forged.length;
    const r = await verifyExportPackage(withManifest(files, m), OPTS);
    expect(r.ok).toBe(false);
    expect(/** @type {any} */ (r.checks.manifest).error).toMatch(/digest/);
  });
});

describe("adding or removing a file fails", () => {
  it("an extra file", async () => {
    const files = await sample();
    files.set("ai-transcripts/planted.json", Buffer.from("{}"));
    const r = await verifyExportPackage(files, OPTS);
    expect(r.ok).toBe(false);
    expect(/** @type {any} */ (r.checks.manifest).error).toMatch(/extra file.*planted/);
  });

  it("a removed file", async () => {
    const files = await sample();
    files.delete("fhir-r4/audit-bundle.json");
    const r = await verifyExportPackage(files, OPTS);
    expect(r.ok).toBe(false);
    expect(/** @type {any} */ (r.checks.manifest).error).toMatch(/missing.*fhir-r4/);
  });

  it("a missing manifest", async () => {
    const files = await sample();
    files.delete("manifest.json");
    const r = await verifyExportPackage(files, OPTS);
    expect(r.ok).toBe(false);
  });
});

describe("manifest signature", () => {
  it("re-signed with another key fails the published-key trust root", async () => {
    const files = await sample();
    files.set("audit-log.csv", Buffer.from("forged\n"));
    const m = manifestOf(files);
    const entry = m.files.find((/** @type {any} */ f) => f.path === "audit-log.csv");
    entry.sha256 = sha256(Buffer.from("forged\n"));
    entry.bytes = 7;
    m.digest = manifestDigest(m);
    m.tsa_anchor.anchored_data = m.digest;
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    m.signature.value = `ed25519:${sign(null, Buffer.from(`${MANIFEST_DOMAIN}:${m.digest}`), privateKey).toString("base64")}`;
    m.signature.public_key_pem = publicKey.export({ type: "spki", format: "pem" });
    const r = await verifyExportPackage(withManifest(files, m), OPTS);
    expect(r.ok).toBe(false);
    expect(/** @type {any} */ (r.checks.manifest).error).toMatch(/manifest key/);
  });

  it("is domain-separated from entry signatures, in both directions", () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const digest = "a".repeat(64);
    const manifest = /** @type {any} */ ({ digest, signature: {} });

    // An entry signature is over the bare 64-char hex hash.
    const entrySig = sign(null, Buffer.from(digest), privateKey).toString("base64");
    manifest.signature.value = `ed25519:${entrySig}`;
    expect(checkManifestSignature(manifest, publicKey).ok).toBe(false);

    // A manifest signature over the same digest does not verify as an entry.
    const manifestSig = sign(
      null,
      Buffer.from(`${MANIFEST_DOMAIN}:${digest}`),
      privateKey,
    ).toString("base64");
    manifest.signature.value = `ed25519:${manifestSig}`;
    expect(checkManifestSignature(manifest, publicKey).ok).toBe(true);
    const asEntry = checkSignatures(
      { entries: [{ seq: 1, hash: digest, signature: `ed25519:${manifestSig}` }] },
      { publicKey },
    );
    expect(asEntry.ok).toBe(false);
  });

  it("for another tenant fails", async () => {
    const files = await sample();
    const m = manifestOf(files);
    m.tenant_id = "someone-else";
    m.digest = manifestDigest(m);
    m.tsa_anchor.anchored_data = m.digest;
    const r = await verifyExportPackage(withManifest(files, m), OPTS);
    expect(r.ok).toBe(false);
    expect(/** @type {any} */ (r.checks.manifest).error).toMatch(/tenant/);
  });

  it("under a key published as revoked fails when no timestamp proves it predates the revocation", async () => {
    const files = await sample();
    const doc = JSON.parse(await readFile(KEYS, "utf8"));
    doc.keys = doc.keys.map((/** @type {any} */ k) => ({
      ...k,
      status: "revoked",
      revoked_at: "2000-01-01T00:00:00Z",
    }));
    const dir = await mkdtemp(join(tmpdir(), "hasp-keys-"));
    tmpDirs.push(dir);
    const keysFile = join(dir, "keys.json");
    await writeFile(keysFile, JSON.stringify(doc));
    const r = await verifyExportPackage(files, { skipTsa: true, keysFile });
    expect(r.checks.manifest).toMatchObject({ ok: false });
  });
});

describe("manifest shape", () => {
  it("refuses an unsorted or duplicated file list", async () => {
    const files = await sample();
    const m = manifestOf(files);
    m.files.reverse();
    expect(checkManifestFiles(m, files)).toMatchObject({ ok: false });
  });

  it("refuses a TSA anchor over anything but the manifest digest", async () => {
    const files = await sample();
    const m = manifestOf(files);
    m.tsa_anchor.anchored_data = "0".repeat(64);
    expect(checkManifestFiles(m, files)).toMatchObject({ ok: false });
  });
});

describe("zip reader", () => {
  it("refuses a ZIP that lists the same name twice", () => {
    const zip = storedZip([
      ["a.json", Buffer.from("one")],
      ["a.json", Buffer.from("two")],
    ]);
    expect(() => readZip(zip)).toThrow(/more than once/);
  });

  it("reads stored entries and skips directory entries", () => {
    const files = readZip(
      storedZip([
        ["dir/", Buffer.alloc(0)],
        ["dir/x.txt", Buffer.from("x")],
      ]),
    );
    expect([...files.keys()]).toEqual(["dir/x.txt"]);
  });

  it("refuses something that is not a ZIP", () => {
    expect(() => readZip(Buffer.from("not a zip"))).toThrow(/not a ZIP/);
  });
});

describe("cli", () => {
  it("verifies the sample ZIP and fails a tampered one", async () => {
    const ok = await run([ZIP, "--skip-tsa", "--keys-file", KEYS]);
    expect(ok.code).toBe(0);
    expect(ok.stdout).toMatch(/manifest binds every file \(4 files/);

    const files = await sample();
    files.set("audit-log.csv", Buffer.from("tampered\n"));
    const dir = await mkdtemp(join(tmpdir(), "hasp-zip-"));
    tmpDirs.push(dir);
    const tampered = join(dir, "tampered.zip");
    await writeFile(tampered, storedZip([...files]));
    const bad = await run([tampered, "--skip-tsa", "--keys-file", KEYS]);
    expect(bad.code).toBe(1);
    expect(bad.stdout).toMatch(/does not match its manifest hash: audit-log\.csv/);
  });
});

/** @param {string[]} args */
function run(args) {
  return new Promise((res) => {
    const proc = spawn(process.execPath, [CLI, ...args], { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    proc.stdout.on("data", (c) => {
      stdout += c;
    });
    proc.on("close", (code) => res({ code, stdout }));
  }).then((/** @type {any} */ r) => /** @type {{code: number, stdout: string}} */ (r));
}

/**
 * A minimal stored (uncompressed) ZIP writer, for building tampered packages.
 * @param {Array<[string, Buffer]>} entries
 */
function storedZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const [name, data] of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    locals.push(local, nameBuf, data);
    centrals.push(central, nameBuf);
    offset += 30 + nameBuf.length + data.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

/** @param {Buffer} buf */
function crc32(buf) {
  let c = ~0;
  for (const byte of buf) {
    c ^= byte;
    for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1;
  }
  return ~c >>> 0;
}

describe("package reading and malformed packages", () => {
  it("reads the ZIP from disk, not only an extracted directory", async () => {
    const files = await readExportPackage(ZIP);
    expect([...files.keys()].sort()).toContain("manifest.json");
    expect((await verifyExportPackage(files, OPTS)).ok).toBe(true);
  });

  it("fails a manifest.json that is not JSON", async () => {
    const files = await sample();
    files.set("manifest.json", Buffer.from("{not json"));
    const r = await verifyExportPackage(files, OPTS);
    expect(r.ok).toBe(false);
    expect(/** @type {any} */ (r.checks.manifest).error).toMatch(/not valid JSON/);
  });

  it("fails an audit-export.json that is not JSON even when the manifest lists its hash", async () => {
    const files = await sample();
    const broken = Buffer.from("{not json");
    files.set("audit-export.json", broken);
    const m = manifestOf(files);
    const entry = m.files.find((/** @type {any} */ f) => f.path === "audit-export.json");
    entry.sha256 = sha256(broken);
    entry.bytes = broken.length;
    m.digest = manifestDigest(m);
    m.tsa_anchor.anchored_data = m.digest;
    const r = await verifyExportPackage(withManifest(files, m), OPTS);
    expect(r.ok).toBe(false);
    expect(/** @type {any} */ (r.checks.manifest).error).toMatch(
      /audit-export\.json is not valid JSON/,
    );
  });

  it("fails a signature that does not verify under the published key", async () => {
    const files = await sample();
    const m = manifestOf(files);
    const sig = Buffer.from(m.signature.value.slice("ed25519:".length), "base64");
    sig[0] ^= 0xff;
    m.signature.value = `ed25519:${sig.toString("base64")}`;
    const r = await verifyExportPackage(withManifest(files, m), OPTS);
    expect(/** @type {any} */ (r.checks.manifest).error).toBe("manifest signature invalid");

    m.signature.value = "rsa:AAAA";
    const r2 = await verifyExportPackage(withManifest(files, m), OPTS);
    expect(/** @type {any} */ (r2.checks.manifest).error).toMatch(/signature format invalid/);
  });
});

describe("manifest timestamp", () => {
  // The stub reports a successful `openssl ts -verify` and the genTime given
  // in FAKE_GEN_TIME; the token's cryptography is covered by the TSA suites.
  const FAKE_OPENSSL = resolve(FIXTURES, "fake-openssl.mjs");
  afterEach(() => {
    delete process.env.FAKE_GEN_TIME;
  });

  /** @param {string} revokedAt */
  async function revokedKeysFile(revokedAt) {
    const doc = JSON.parse(await readFile(KEYS, "utf8"));
    doc.keys = doc.keys.map((/** @type {any} */ k) => ({
      ...k,
      status: "revoked",
      revoked_at: revokedAt,
    }));
    const dir = await mkdtemp(join(tmpdir(), "hasp-keys-"));
    tmpDirs.push(dir);
    const keysFile = join(dir, "keys.json");
    await writeFile(keysFile, JSON.stringify(doc));
    return keysFile;
  }

  it("reports the token's genTime when the timestamp verifies", async () => {
    process.env.FAKE_GEN_TIME = "Nov 23 00:00:00 2026 GMT";
    const r = await verifyExportPackage(await sample(), {
      keysFile: KEYS,
      opensslPath: FAKE_OPENSSL,
    });
    expect(r.checks.manifest).toMatchObject({
      ok: true,
      genTime: expect.stringMatching(/^2026-11-23/),
    });
  });

  it("accepts a key revoked after the manifest's timestamp, and refuses one revoked before it", async () => {
    process.env.FAKE_GEN_TIME = "Nov 23 00:00:00 2026 GMT";
    const later = await verifyExportPackage(await sample(), {
      keysFile: await revokedKeysFile("2026-12-01T00:00:00Z"),
      opensslPath: FAKE_OPENSSL,
    });
    expect(later.checks.manifest).toMatchObject({ ok: true });

    const earlier = await verifyExportPackage(await sample(), {
      keysFile: await revokedKeysFile("2026-11-22T23:00:00Z"),
      opensslPath: FAKE_OPENSSL,
    });
    expect(earlier.checks.manifest).toMatchObject({ ok: false });
  });

  it("fails when the manifest's token does not verify", async () => {
    // A stub that fails `ts -verify` for the manifest's token only.
    const dir = await mkdtemp(join(tmpdir(), "hasp-openssl-"));
    tmpDirs.push(dir);
    const stub = join(dir, "openssl.mjs");
    await writeFile(
      stub,
      `#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
const a = process.argv.slice(2);
if (a.includes("-verify") && readFileSync(a[a.indexOf("-in") + 1], "utf8") === "FORGED") {
  process.stderr.write("Verification: FAILED\\n"); process.exit(1);
}
const r = spawnSync(process.execPath, [${JSON.stringify(FAKE_OPENSSL)}, ...a], { stdio: "inherit" });
process.exit(r.status ?? 1);
`,
      { mode: 0o755 },
    );
    process.env.FAKE_GEN_TIME = "Nov 23 00:00:00 2026 GMT";
    const files = await sample();
    const m = manifestOf(files);
    m.tsa_anchor.tsa_tsr_base64 = Buffer.from("FORGED").toString("base64");
    const r = await verifyExportPackage(withManifest(files, m), {
      keysFile: KEYS,
      opensslPath: stub,
    });
    expect(r.ok).toBe(false);
    expect(/** @type {any} */ (r.checks.manifest).error).toMatch(/manifest TSA anchor/);
  });
});

describe("manifest shape is refused, not coerced", () => {
  /** @type {Array<[string, (m: any) => void]>} */
  const cases = [
    [
      "not an object",
      (m) => {
        for (const k of Object.keys(m)) delete m[k];
      },
    ],
    ["unknown version", (m) => (m.manifest_version = "2.0")],
    ["no tenant", (m) => (m.tenant_id = "")],
    ["bad created_at", (m) => (m.created_at = "yesterday")],
    ["bad digest", (m) => (m.digest = "xyz")],
    ["no files array", (m) => (m.files = {})],
    ["control character in a path", (m) => (m.files[0].path = "a\nb")],
    ["the manifest listing itself", (m) => (m.files[0].path = "manifest.json")],
    ["a directory entry", (m) => (m.files[0].path = "ai-transcripts/")],
    ["a negative size", (m) => (m.files[0].bytes = -1)],
    ["no signature block", (m) => delete m.signature],
    ["no timestamp block", (m) => delete m.tsa_anchor],
  ];
  for (const [label, mutate] of cases) {
    it(label, async () => {
      const files = await sample();
      const m = manifestOf(files);
      mutate(m);
      expect(checkManifestFiles(m, files)).toMatchObject({ ok: false });
    });
  }
  it("a value that is not an object at all", async () => {
    expect(checkManifestFiles(null, await sample())).toMatchObject({ ok: false });
  });
});

describe("zip reader refuses what it does not support", () => {
  const good = () => storedZip([["a.txt", Buffer.from("hello")]]);
  /** Offset of the single central-directory header in `good()`. */
  const CD = 30 + 5 + 5;

  it("ZIP64 archives", () => {
    const z = good();
    z.writeUInt32LE(0xffffffff, z.length - 22 + 16);
    expect(() => readZip(z)).toThrow(/ZIP64/);
    const e = good();
    e.writeUInt32LE(0xffffffff, CD + 20);
    expect(() => readZip(e)).toThrow(/ZIP64/);
  });

  it("a central directory outside the file", () => {
    const z = good();
    z.writeUInt32LE(z.length, z.length - 22 + 16);
    expect(() => readZip(z)).toThrow(/outside the file/);
  });

  it("a malformed central directory entry", () => {
    const z = good();
    z.writeUInt32LE(0, CD);
    expect(() => readZip(z)).toThrow(/malformed central directory/);
  });

  it("an encrypted entry", () => {
    const z = good();
    z.writeUInt16LE(1, CD + 8);
    expect(() => readZip(z)).toThrow(/encrypted/);
  });

  it("a malformed local header", () => {
    const z = good();
    z.writeUInt32LE(0, 0);
    expect(() => readZip(z)).toThrow(/malformed local header/);
  });

  it("an entry that runs past the end of the file", () => {
    const z = good();
    z.writeUInt32LE(10_000, CD + 20);
    expect(() => readZip(z)).toThrow(/past the end/);
  });

  it("an unsupported compression method", () => {
    const z = good();
    z.writeUInt16LE(12, CD + 10);
    expect(() => readZip(z)).toThrow(/compression method 12/);
  });

  it("an entry whose size does not match", () => {
    const z = good();
    z.writeUInt32LE(6, CD + 24);
    expect(() => readZip(z)).toThrow(/wrong size/);
  });
});
