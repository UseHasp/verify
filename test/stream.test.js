/**
 * Audit stream partitions: the hourly `.jsonl.gz` objects audit delivery
 * writes. A partition is trusted only through the tenant's published key and
 * the hash linkage between its events, so each test breaks one of those and
 * expects a failure naming it.
 */
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync, gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { verifyStreamPartitions } from "../src/stream.js";

const here = dirname(fileURLToPath(import.meta.url));
const CLI = resolve(here, "..", "src", "cli.js");
const TENANT = "0198c1d2-7a4e-7b3f-9c2d-5e6f7a8b9c0d";
const KEY_ID = "org-key-v1";
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const PEM = publicKey.export({ type: "spki", format: "pem" }).toString();
const dir = mkdtempSync(join(tmpdir(), "hasp-stream-"));

function keysFile(overrides = {}) {
  const path = join(dir, `keys-${Math.random().toString(36).slice(2)}.json`);
  writeFileSync(
    path,
    JSON.stringify({
      tenant_id: TENANT,
      keys: [{ key_id: KEY_ID, public_key_pem: PEM, status: "active", ...overrides }],
    }),
  );
  return path;
}

function eventId(n) {
  return `evt_01k${String(n).padStart(23, "0")}`;
}

/** A sealed chain of `count` events, as the audit stream emits them. */
function chain(count, start = 0, previous = null) {
  const events = [];
  let prev = previous;
  for (let i = start; i < start + count; i++) {
    const hash = createHash("sha256").update(`event-${i}-${prev}`).digest("hex");
    events.push({
      object: "audit_event",
      id: eventId(i),
      action: "record.created",
      entity_type: "record",
      entity_id: `rec-${i}`,
      user_id: "user-1",
      ip_address: null,
      metadata: {},
      integrity_hash: hash,
      created_at: `2026-11-26T10:${String(i).padStart(2, "0")}:00+00:00`,
      previous_hash: prev,
      signature: `ed25519:${sign(null, Buffer.from(hash, "utf8"), privateKey).toString("base64")}`,
      signing_key_id: KEY_ID,
    });
    prev = hash;
  }
  return events;
}

function partition(events, name = "10.jsonl.gz", tenant = TENANT) {
  const lines = events.map((event) =>
    JSON.stringify({
      class_uid: 6003,
      metadata: { uid: event.id, tenant_uid: tenant },
      unmapped: { hasp_event: event, hasp_batch: { org_id: tenant } },
    }),
  );
  return { name, bytes: gzipSync(`${lines.join("\n")}\n`) };
}

describe("verifyStreamPartitions", () => {
  it("verifies signatures and linkage across hourly partitions", async () => {
    const first = chain(3);
    const second = chain(2, 3, first[2].integrity_hash);
    const r = await verifyStreamPartitions(
      [partition(first, "10.jsonl.gz"), partition(second, "11.jsonl.gz")],
      { keysFile: keysFile() },
    );
    expect(r.ok).toBe(true);
    expect(r.events).toBe(5);
    expect(r.tenant_id).toBe(TENANT);
    expect(r.first_event_id).toBe(first[0].id);
    expect(r.last_event_id).toBe(second[1].id);
  });

  it("fails when a partition is left out, because the chain no longer links", async () => {
    const first = chain(2);
    const second = chain(2, 2, first[1].integrity_hash);
    const third = chain(2, 4, second[1].integrity_hash);
    const r = await verifyStreamPartitions([partition(first), partition(third, "12.jsonl.gz")], {
      keysFile: keysFile(),
    });
    expect(r.ok).toBe(false);
    expect(r.checks.chain.error).toMatch(/chain broken between/);
  });

  it("fails when an event is dropped from the middle of a partition", async () => {
    const events = chain(4);
    events.splice(1, 1);
    const r = await verifyStreamPartitions([partition(events)], { keysFile: keysFile() });
    expect(r.ok).toBe(false);
    expect(r.checks.chain.error).toMatch(/previous_hash does not match/);
  });

  it("fails when an event's hash is altered after signing", async () => {
    const events = chain(3);
    const forged = createHash("sha256").update("forged").digest("hex");
    events[2].integrity_hash = forged;
    const r = await verifyStreamPartitions([partition(events)], { keysFile: keysFile() });
    expect(r.ok).toBe(false);
    expect(r.checks.signatures.error).toMatch(new RegExp(`signature invalid for ${events[2].id}`));
  });

  it("fails when the events were signed by a key the tenant did not publish", async () => {
    const other = generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" });
    const r = await verifyStreamPartitions([partition(chain(2))], {
      keysFile: keysFile({ public_key_pem: other.toString() }),
    });
    expect(r.ok).toBe(false);
    expect(r.checks.signatures.error).toMatch(/signature invalid/);
  });

  it("refuses a keys document published for another tenant", async () => {
    const r = await verifyStreamPartitions([partition(chain(2), "10.jsonl.gz", "another-tenant")], {
      keysFile: keysFile(),
    });
    expect(r.ok).toBe(false);
    expect(r.checks.publishedKey.error).toMatch(/refusing to trust it/);
  });

  it("fails closed on a revoked key: a partition has no timestamp to prove the signature predates it", async () => {
    const r = await verifyStreamPartitions([partition(chain(2))], {
      keysFile: keysFile({ status: "revoked", revoked_at: "2026-11-27T00:00:00Z" }),
    });
    expect(r.ok).toBe(false);
    expect(r.checks.signatures.error).toMatch(/revoked/);
  });

  it("collapses an identical redelivered event, since delivery is at-least-once", async () => {
    const events = chain(3);
    const r = await verifyStreamPartitions([partition([...events, events[2]])], {
      keysFile: keysFile(),
    });
    expect(r.ok).toBe(true);
    expect(r.events).toBe(3);
    expect(r.duplicates).toBe(1);
  });

  it("fails when one event id carries two different events", async () => {
    const events = chain(3);
    const r = await verifyStreamPartitions(
      [partition([...events, { ...events[2], integrity_hash: "f".repeat(64) }])],
      { keysFile: keysFile() },
    );
    expect(r.ok).toBe(false);
    expect(r.checks.chain.error).toMatch(/appears twice with different contents/);
  });

  it("fails when a duplicate keeps the same id and hash but alters another field", async () => {
    const events = chain(3);
    const r = await verifyStreamPartitions(
      [partition([...events, { ...events[2], action: "record.deleted" }])],
      { keysFile: keysFile() },
    );
    expect(r.ok).toBe(false);
    expect(r.checks.chain.error).toMatch(/appears twice with different contents/);
  });

  it("fails when a duplicate event id belongs to another tenant", async () => {
    const events = chain(2);
    const r = await verifyStreamPartitions(
      [partition(events), partition([events[1]], "11.jsonl.gz", "another-tenant")],
      { keysFile: keysFile() },
    );
    expect(r.ok).toBe(false);
    expect(r.checks.tenant.error).toMatch(/one tenant/);
  });

  it("rejects a non-Ed25519 published key cleanly without throwing", async () => {
    const { publicKey: ecKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const ecPem = ecKey.export({ type: "spki", format: "pem" }).toString();
    const r = await verifyStreamPartitions([partition(chain(2))], {
      keysFile: keysFile({ public_key_pem: ecPem }),
    });
    expect(r.ok).toBe(false);
    expect(r.checks.publishedKey.error).toMatch(/expected ed25519/);
  });

  it("fails cleanly on a malformed signature payload", async () => {
    const events = chain(2);
    events[1].signature = "ed25519:not-valid-base64!!!";
    const r = await verifyStreamPartitions([partition(events)], { keysFile: keysFile() });
    expect(r.ok).toBe(false);
    expect(r.checks.signatures.error).toMatch(/signature invalid/);
  });

  it("refuses partitions mixing two tenants", async () => {
    const events = chain(2);
    const r = await verifyStreamPartitions(
      [partition(events.slice(0, 1)), partition(events.slice(1), "11.jsonl.gz", "another-tenant")],
      { keysFile: keysFile() },
    );
    expect(r.ok).toBe(false);
    expect(r.checks.tenant.error).toMatch(/one tenant/);
  });

  it("rejects an unsigned test event, which is not part of the chain", async () => {
    const test = { ...chain(1)[0], id: "evt_test_x", signature: null, integrity_hash: null };
    const r = await verifyStreamPartitions([partition([test])], { keysFile: keysFile() });
    expect(r.ok).toBe(false);
    expect(r.checks.schema.error).toMatch(/test event/);
  });

  it("reads plain (uncompressed) JSON Lines too", async () => {
    const p = partition(chain(2));
    const plain = { name: "10.jsonl", bytes: gunzipSync(p.bytes) };
    const r = await verifyStreamPartitions([plain], { keysFile: keysFile() });
    expect(r.ok).toBe(true);
  });
});

function run(args) {
  return new Promise((res) => {
    const proc = spawn(process.execPath, [CLI, ...args], { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    proc.stdout.on("data", (c) => (stdout += c));
    proc.stderr.on("data", (c) => (stderr += c));
    proc.on("close", (code) => res({ code, stdout, stderr }));
  });
}

describe("cli: stream partitions", () => {
  const first = chain(2);
  const second = chain(2, 2, first[1].integrity_hash);
  const a = join(dir, "10.jsonl.gz");
  const b = join(dir, "11.jsonl.gz");
  writeFileSync(a, partition(first).bytes);
  writeFileSync(b, partition(second).bytes);

  it("verifies several partitions passed oldest first", async () => {
    const r = await run([a, b, "--keys-file", keysFile()]);
    expect(r.code).toBe(0);
    expect(r.stdout).toMatch(/chain linked \(4 events/);
    expect(r.stdout).toMatch(/VERIFIED\./);
  });

  it("fails when partitions are passed out of order", async () => {
    const r = await run([b, a, "--keys-file", keysFile(), "--json"]);
    expect(r.code).toBe(1);
    expect(JSON.parse(r.stdout).checks.chain.ok).toBe(false);
  });

  it("still refuses two positional arguments for an export", async () => {
    const r = await run(["export.json", "other.json"]);
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/unexpected positional argument other\.json/);
  });
});
