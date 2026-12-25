import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createFirestoreAlertStore, fromFirestore, toFirestore } from "../src/store/firestoreStore.js";
import { ingestNvdResponse } from "../src/pipeline.js";
import { upsertAlerts } from "../src/store/upsert.js";
import { parseKevCatalog } from "../src/ingest/kev.js";
import { parseEpssResponse } from "../src/ingest/epss.js";
import { FakeFirestore, FakeTimestamp } from "./helpers/fakeFirestore.js";

const load = (name) =>
  JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8"));
const rolesConfig = load("../../config/roles.json");
const nvdJson = load("nvd-sample.json");
const kevMap = parseKevCatalog(load("kev-sample.json"));
const epssMap = parseEpssResponse(load("epss-sample.json"));
const NOW = new Date("2099-06-01T00:00:00Z");
const LATER = new Date("2099-06-02T00:00:00Z");

test("Firestore Timestamps come back as Dates", () => {
  const out = fromFirestore({ updatedAt: new FakeTimestamp(new Date("2099-01-01T00:00:00Z")), summary: "x" });
  assert.ok(out.updatedAt instanceof Date);
  assert.equal(out.updatedAt.toISOString(), "2099-01-01T00:00:00.000Z");
  assert.equal(out.summary, "x");
});

test("undefined fields are dropped before writing", () => {
  assert.deepEqual(toFirestore({ a: 1, b: undefined, c: null }), { a: 1, c: null });
});

test("setMany then getMany round-trips documents and returns Dates", async () => {
  const db = new FakeFirestore();
  const store = createFirestoreAlertStore(db);
  await store.setMany([{ alertId: "CVE-2099-1", summary: "a", updatedAt: NOW, sourceIds: ["nvd"] }]);
  const found = await store.getMany(["CVE-2099-1", "CVE-2099-missing"]);
  assert.equal(found.size, 1);
  const doc = found.get("CVE-2099-1");
  assert.equal(doc.summary, "a");
  assert.ok(doc.updatedAt instanceof Date);
});

test("getMany handles more IDs than one read chunk", async () => {
  const db = new FakeFirestore();
  const store = createFirestoreAlertStore(db);
  const docs = Array.from({ length: 250 }, (_, i) => ({ alertId: `CVE-2099-${i}`, sourceIds: [] }));
  await store.setMany(docs);
  const found = await store.getMany(docs.map((d) => d.alertId));
  assert.equal(found.size, 250);
});

test("writes are split into batches under the Firestore limit", async () => {
  const db = new FakeFirestore();
  const store = createFirestoreAlertStore(db);
  const docs = Array.from({ length: 450 }, (_, i) => ({ alertId: `CVE-2099-${i}`, sourceIds: [] }));
  await store.setMany(docs);
  assert.equal(db.commits, 2);
  assert.equal(db.countPrefix("alerts/"), 450);
});

test("ingesting the same NVD response twice through Firestore creates no duplicates", async () => {
  const db = new FakeFirestore();
  const store = createFirestoreAlertStore(db);
  const first = await ingestNvdResponse({ nvdJson, kevMap, epssMap, rolesConfig, store, sourceId: "nvd", now: NOW });
  assert.deepEqual(first, { created: 3, updated: 0, unchanged: 0 });
  const second = await ingestNvdResponse({ nvdJson, kevMap, epssMap, rolesConfig, store, sourceId: "nvd", now: LATER });
  assert.deepEqual(second, { created: 0, updated: 0, unchanged: 3 });
  assert.equal(db.countPrefix("alerts/"), 3);
});

test("stored Timestamps still drive the newer-wins rule after a round trip", async () => {
  const db = new FakeFirestore();
  db.store.set("alerts/CVE-2099-0009", {
    alertId: "CVE-2099-0009",
    summary: "keep me",
    updatedAt: new FakeTimestamp(new Date("2099-05-01T00:00:00Z")),
    sourceIds: ["nvd"],
  });
  const store = createFirestoreAlertStore(db);
  await upsertAlerts(store, [{ alertId: "CVE-2099-0009", summary: "older", updatedAt: new Date("2099-01-01T00:00:00Z"), sourceIds: ["kev"] }], NOW);
  const doc = db.store.get("alerts/CVE-2099-0009");
  assert.equal(doc.summary, "keep me");
});
