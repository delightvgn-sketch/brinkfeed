import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runNvdIngest, runSources, NVD_SOURCE_ID } from "../src/ingest/runIngest.js";
import { createFirestoreAlertStore } from "../src/store/firestoreStore.js";
import { createFirestoreSourceStore } from "../src/store/firestoreSourceStore.js";
import { FakeFirestore } from "./helpers/fakeFirestore.js";

const load = (name) => JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8"));
const rolesConfig = load("../../config/roles.json");
const categoriesConfig = load("../../config/categories.json");
const DAY = 86_400_000;
const NOW = new Date("2099-06-01T00:00:00Z");

function setup() {
  const db = new FakeFirestore();
  const calls = [];
  const fetchers = {
    fetchNvdRange: async (args) => {
      calls.push(args);
      return load("nvd-sample.json");
    },
    fetchKevJson: async () => load("kev-sample.json"),
    fetchEpssJson: async () => load("epss-sample.json"),
  };
  const deps = {
    store: createFirestoreAlertStore(db),
    sourceState: createFirestoreSourceStore(db),
    rolesConfig,
    categoriesConfig,
    apiKey: undefined,
    fetchers,
  };
  return { db, calls, deps };
}

test("first run backfills the requested window, stores enriched alerts, and saves the cursor", async () => {
  const { db, calls, deps } = setup();
  const result = await runNvdIngest({ ...deps, now: NOW, lookbackDays: 30 });
  assert.equal(result.status, "ok");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].start.getTime(), NOW.getTime() - 30 * DAY);
  assert.equal(db.countPrefix("alerts/"), 3);
  assert.ok([...db.store.values()].some((d) => d.kevListed === true), "a KEV-listed alert should be marked");
  assert.equal((await deps.sourceState.get(NVD_SOURCE_ID)).lastEnd, NOW.toISOString());
});

test("second run starts from the saved cursor and creates no duplicates", async () => {
  const { db, calls, deps } = setup();
  await runNvdIngest({ ...deps, now: NOW });
  const later = new Date(NOW.getTime() + DAY);
  const result = await runNvdIngest({ ...deps, now: later });
  assert.equal(calls[1].start.getTime(), NOW.getTime());
  assert.equal(result.created, 0);
  assert.equal(db.countPrefix("alerts/"), 3);
});

test("a long backfill is split into NVD-sized windows", async () => {
  const { calls, deps } = setup();
  await runNvdIngest({ ...deps, now: NOW, lookbackDays: 300 });
  assert.equal(calls.length, 3);
});

test("a failed KEV fetch records an error and leaves the cursor where it was", async () => {
  const { db, deps } = setup();
  const broken = { ...deps, fetchers: { ...deps.fetchers, fetchKevJson: async () => { throw new Error("HTTP 503 from www.cisa.gov"); } } };
  const report = await runSources({
    sources: [{ id: NVD_SOURCE_ID, run: () => runNvdIngest({ ...broken, now: NOW }) }],
    sourceState: deps.sourceState,
    now: NOW,
  });
  assert.equal(report.nvd.status, "error");
  assert.equal(report.nvd.message, "HTTP 503 from www.cisa.gov");
  assert.equal(db.countPrefix("alerts/"), 0);
  assert.equal((await deps.sourceState.get(NVD_SOURCE_ID)).lastEnd, undefined);
});

test("a failing source does not stop the others", async () => {
  const { deps } = setup();
  const ran = [];
  const report = await runSources({
    sources: [
      { id: "broken", run: async () => { throw new Error("boom"); } },
      { id: "fine", run: async () => { ran.push("fine"); return { status: "ok" }; } },
    ],
    sourceState: deps.sourceState,
    now: NOW,
  });
  assert.deepEqual(ran, ["fine"]);
  assert.equal(report.broken.status, "error");
  assert.equal(report.fine.status, "ok");
  assert.equal((await deps.sourceState.get("broken")).lastError, "boom");
});

test("nothing new since the cursor is skipped without fetching", async () => {
  const { calls, deps } = setup();
  await runNvdIngest({ ...deps, now: NOW });
  const result = await runNvdIngest({ ...deps, now: NOW });
  assert.equal(result.status, "skipped");
  assert.equal(calls.length, 1);
});
