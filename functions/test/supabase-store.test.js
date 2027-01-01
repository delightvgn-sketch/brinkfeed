import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createSupabaseAlertStore, createSupabaseSourceStore, toAlertRow } from "../src/store/supabaseStore.js";
import { upsertAlerts } from "../src/store/upsert.js";
import { runNvdIngest, runSources, NVD_SOURCE_ID } from "../src/ingest/runIngest.js";
import { FakeSupabase } from "./helpers/fakeSupabase.js";

const load = (name) => JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8"));
const rolesConfig = load("../../config/roles.json");
const categoriesConfig = load("../../config/categories.json");
const DAY = 86_400_000;
const NOW = new Date("2099-06-01T00:00:00Z");

test("alerts keep their dates as Dates after a round trip", async () => {
  const client = new FakeSupabase();
  const store = createSupabaseAlertStore(client);
  await store.setMany([{ alertId: "CVE-2099-1", summary: "a", updatedAt: NOW, sourceIds: ["nvd"], epss: 0.2, kevListed: true }]);
  const found = await store.getMany(["CVE-2099-1", "CVE-2099-missing"]);
  assert.equal(found.size, 1);
  const doc = found.get("CVE-2099-1");
  assert.ok(doc.updatedAt instanceof Date);
  assert.equal(doc.updatedAt.getTime(), NOW.getTime());
  assert.equal(doc.summary, "a");
});

test("the indexed columns mirror the alert", () => {
  const row = toAlertRow({ alertId: "CVE-2099-2", updatedAt: NOW, kevListed: false, epss: 0.5 });
  assert.equal(row.alert_id, "CVE-2099-2");
  assert.equal(row.updated_at, NOW.toISOString());
  assert.equal(row.kev_listed, false);
  assert.equal(row.epss, 0.5);
});

test("large reads and writes are chunked", async () => {
  const client = new FakeSupabase();
  const store = createSupabaseAlertStore(client);
  const docs = Array.from({ length: 250 }, (_, i) => ({ alertId: `CVE-2099-${i}`, sourceIds: [] }));
  await store.setMany(docs);
  assert.equal(client.upsertCalls, 3);
  const found = await store.getMany(docs.map((d) => d.alertId));
  assert.equal(found.size, 250);
});

test("a newer stored alert is not overwritten by an older one", async () => {
  const client = new FakeSupabase();
  const store = createSupabaseAlertStore(client);
  await upsertAlerts(store, [{ alertId: "CVE-2099-9", summary: "keep me", updatedAt: new Date("2099-05-01T00:00:00Z"), sourceIds: ["nvd"] }], NOW);
  await upsertAlerts(store, [{ alertId: "CVE-2099-9", summary: "older", updatedAt: new Date("2099-01-01T00:00:00Z"), sourceIds: ["kev"] }], NOW);
  const doc = (await store.getMany(["CVE-2099-9"])).get("CVE-2099-9");
  assert.equal(doc.summary, "keep me");
  assert.deepEqual(doc.sourceIds, ["nvd", "kev"]);
});

test("unchanged alerts are not rewritten", async () => {
  const client = new FakeSupabase();
  const store = createSupabaseAlertStore(client);
  const alert = { alertId: "CVE-2099-8000", sourceIds: ["nvd"], updatedAt: new Date("2099-01-01T00:00:00Z"), summary: "same" };
  await upsertAlerts(store, [alert], NOW);
  const before = client.upsertCalls;
  const counts = await upsertAlerts(store, [{ ...alert }], new Date("2099-06-02T00:00:00Z"));
  assert.deepEqual(counts, { created: 0, updated: 0, unchanged: 1 });
  assert.equal(client.upsertCalls, before);
});

test("source state merges fields across saves", async () => {
  const client = new FakeSupabase();
  const sources = createSupabaseSourceStore(client);
  await sources.set("nvd", { lastStatus: "ok", lastError: null });
  await sources.set("nvd", { lastEnd: NOW.toISOString() });
  const state = await sources.get("nvd");
  assert.equal(state.lastStatus, "ok");
  assert.equal(state.lastEnd, NOW.toISOString());
  assert.equal(state.lastError, null);
});

test("an NVD run through Supabase stores alerts once and resumes from the cursor", async () => {
  const client = new FakeSupabase();
  const deps = {
    store: createSupabaseAlertStore(client),
    sourceState: createSupabaseSourceStore(client),
    rolesConfig,
    categoriesConfig,
    fetchers: {
      fetchNvdRange: async () => load("nvd-sample.json"),
      fetchKevJson: async () => load("kev-sample.json"),
      fetchEpssJson: async () => load("epss-sample.json"),
    },
  };
  const first = await runNvdIngest({ ...deps, now: NOW, lookbackDays: 30 });
  assert.equal(first.created, 3);
  assert.equal(client.tables.alerts.size, 3);
  assert.ok([...client.tables.alerts.values()].some((row) => row.kev_listed === true), "a KEV-listed alert should be marked");
  const second = await runNvdIngest({ ...deps, now: new Date(NOW.getTime() + DAY) });
  assert.equal(second.created, 0);
  assert.equal(client.tables.alerts.size, 3);
  assert.equal((await deps.sourceState.get(NVD_SOURCE_ID)).lastEnd, new Date(NOW.getTime() + DAY).toISOString());
});

test("a Supabase error is recorded as a failed source", async () => {
  const client = new FakeSupabase();
  client.failNext = "permission denied for table alerts";
  const store = createSupabaseAlertStore(client);
  const sourceState = createSupabaseSourceStore(client);
  const report = await runSources({
    sources: [{ id: "nvd", run: async () => { await store.setMany([{ alertId: "CVE-2099-5", sourceIds: [] }]); return { status: "ok" }; } }],
    sourceState,
    now: NOW,
  });
  assert.equal(report.nvd.status, "error");
  assert.equal(report.nvd.message, "permission denied for table alerts");
  assert.equal((await sourceState.get("nvd")).lastError, "permission denied for table alerts");
});
