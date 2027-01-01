import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mergeAlert, upsertAlerts } from "../src/store/upsert.js";
import { ingestNvdResponse, buildAlerts } from "../src/pipeline.js";
import { parseKevCatalog } from "../src/ingest/kev.js";
import { parseEpssResponse } from "../src/ingest/epss.js";

const load = (name) =>
  JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8"));
const rolesConfig = load("../../config/roles.json");
const nvdJson = load("nvd-sample.json");
const kevMap = parseKevCatalog(load("kev-sample.json"));
const epssMap = parseEpssResponse(load("epss-sample.json"));
const NOW = new Date("2099-06-01T00:00:00Z");
const LATER = new Date("2099-06-02T00:00:00Z");

class MemoryStore {
  constructor() {
    this.docs = new Map();
    this.writes = 0;
  }
  async getMany(ids) {
    return new Map(ids.filter((id) => this.docs.has(id)).map((id) => [id, this.docs.get(id)]));
  }
  async setMany(docs) {
    for (const d of docs) {
      this.docs.set(d.alertId, d);
      this.writes++;
    }
  }
}

const base = (over = {}) => ({
  alertId: "CVE-2099-7000",
  kind: "cve",
  cveId: "CVE-2099-7000",
  summary: "original",
  updatedAt: new Date("2099-01-01T00:00:00Z"),
  sourceIds: ["nvd"],
  ...over,
});

test("first run creates every alert with roleScores and tags", async () => {
  const store = new MemoryStore();
  const counts = await ingestNvdResponse({ nvdJson, kevMap, epssMap, rolesConfig, store, sourceId: "nvd", now: NOW });
  assert.deepEqual(counts, { created: 3, updated: 0, unchanged: 0 });
  const doc = store.docs.get("CVE-2099-0001");
  assert.deepEqual(doc.sourceIds, ["nvd"]);
  assert.equal(doc.kevListed, true);
  assert.equal(doc.epss, 0.91234);
  assert.equal(Object.keys(doc.roleScores).length, Object.keys(rolesConfig).length);
  assert.equal(doc.ingestedAt.getTime(), NOW.getTime());
});

test("running the same ingest twice creates no duplicates", async () => {
  const store = new MemoryStore();
  await ingestNvdResponse({ nvdJson, kevMap, epssMap, rolesConfig, store, sourceId: "nvd", now: NOW });
  const counts = await ingestNvdResponse({ nvdJson, kevMap, epssMap, rolesConfig, store, sourceId: "nvd", now: LATER });
  assert.deepEqual(counts, { created: 0, updated: 0, unchanged: 3 });
  assert.equal(store.docs.size, 3);
});

test("the same alert from a second source merges sourceIds", async () => {
  const store = new MemoryStore();
  await upsertAlerts(store, [base({ sourceIds: ["nvd"] })], NOW);
  const counts = await upsertAlerts(store, [base({ sourceIds: ["kev"] })], LATER);
  assert.equal(counts.updated, 1);
  assert.deepEqual(store.docs.get("CVE-2099-7000").sourceIds, ["nvd", "kev"]);
});

test("an older incoming record never overwrites newer stored content", () => {
  const existing = base({ summary: "newer", updatedAt: new Date("2099-05-01T00:00:00Z"), ingestedAt: NOW });
  const older = base({ summary: "older", updatedAt: new Date("2099-01-01T00:00:00Z"), sourceIds: ["kev"] });
  const { doc, outcome } = mergeAlert(existing, older, LATER);
  assert.equal(doc.summary, "newer");
  assert.deepEqual(doc.sourceIds, ["nvd", "kev"]);
  assert.equal(outcome, "updated");
});

test("a newer incoming record replaces content and keeps the original ingestedAt", () => {
  const existing = base({ summary: "old", ingestedAt: NOW });
  const newer = base({ summary: "fresh", updatedAt: new Date("2099-03-01T00:00:00Z") });
  const { doc, outcome } = mergeAlert(existing, newer, LATER);
  assert.equal(doc.summary, "fresh");
  assert.equal(doc.ingestedAt.getTime(), NOW.getTime());
  assert.equal(doc.lastSeenAt.getTime(), LATER.getTime());
  assert.equal(outcome, "updated");
});

test("duplicates inside one batch collapse to one stored document", async () => {
  const store = new MemoryStore();
  const counts = await upsertAlerts(store, [base({ sourceIds: ["nvd"] }), base({ sourceIds: ["kev"] })], NOW);
  assert.deepEqual(counts, { created: 1, updated: 1, unchanged: 0 });
  assert.equal(store.docs.size, 1);
  assert.equal(store.writes, 1);
  assert.deepEqual(store.docs.get("CVE-2099-7000").sourceIds, ["nvd", "kev"]);
});

test("nothing is written when there is nothing to write", async () => {
  const store = new MemoryStore();
  const counts = await upsertAlerts(store, [], NOW);
  assert.deepEqual(counts, { created: 0, updated: 0, unchanged: 0 });
  assert.equal(store.writes, 0);
});

test("buildAlerts tags each alert with its source and scores it for every role", () => {
  const alerts = buildAlerts({ nvdJson, kevMap, epssMap, rolesConfig, sourceId: "nvd" });
  assert.equal(alerts.length, 3);
  for (const a of alerts) {
    assert.deepEqual(a.sourceIds, ["nvd"]);
    for (const score of Object.values(a.roleScores)) {
      assert.ok(Number.isInteger(score) && score >= 0 && score <= 100);
    }
  }
});

test("alerts that did not change are not rewritten", async () => {
  const store = new MemoryStore();
  const OLD = new Date("2099-01-01T00:00:00Z");
  const LATER_RUN = new Date("2099-06-02T00:00:00Z");
  const alert = { alertId: "CVE-2099-8000", sourceIds: ["nvd"], updatedAt: OLD, summary: "same" };
  await upsertAlerts(store, [alert], NOW);
  const writesAfterFirst = store.writes;
  const counts = await upsertAlerts(store, [{ ...alert }], LATER_RUN);
  assert.deepEqual(counts, { created: 0, updated: 0, unchanged: 1 });
  assert.equal(store.writes, writesAfterFirst);
});
