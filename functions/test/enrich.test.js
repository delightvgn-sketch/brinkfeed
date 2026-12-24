import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseKevCatalog, parseKevDate } from "../src/ingest/kev.js";
import { parseEpssResponse, buildEpssBatches, EPSS_BATCH_SIZE } from "../src/ingest/epss.js";
import { applyKev, applyEpss } from "../src/normalize/enrich.js";

const load = (name) =>
  JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8"));

const kev = parseKevCatalog(load("kev-sample.json"));
const epss = parseEpssResponse(load("epss-sample.json"));

test("KEV: keeps valid entries and skips malformed IDs", () => {
  assert.equal(kev.size, 2);
  assert.equal(kev.has("NOT-A-CVE"), false);
});

test("KEV: lowercase CVE IDs are normalized to uppercase", () => {
  assert.equal(kev.has("CVE-2099-0005"), true);
  assert.equal(kev.has("cve-2099-0005"), false);
});

test("KEV: due date parsed as UTC, ransomware flag and vendor/product lowercased", () => {
  const e = kev.get("CVE-2099-0001");
  assert.equal(e.dueDate.toISOString(), "2099-01-31T00:00:00.000Z");
  assert.equal(e.ransomwareKnown, true);
  assert.equal(e.vendor, "examplevendor");
  assert.equal(e.product, "examplebrowser");
  assert.equal(kev.get("CVE-2099-0005").ransomwareKnown, false);
});

test("KEV: invalid dates become null", () => {
  assert.equal(parseKevDate("31-01-2099"), null);
  assert.equal(parseKevDate(undefined), null);
  assert.equal(parseKevDate("2099-13-45"), null);
});

test("EPSS: converts string scores to numbers", () => {
  assert.equal(epss.get("CVE-2099-0001").epss, 0.91234);
  assert.equal(epss.get("CVE-2099-0002").percentile, 0.051);
});

test("EPSS: out-of-range scores are skipped", () => {
  assert.equal(epss.has("CVE-2099-0003"), false);
});

test("EPSS: batches hold at most 100 unique IDs", () => {
  const ids = Array.from({ length: 250 }, (_, i) => `CVE-2099-${String(i).padStart(4, "0")}`);
  const batches = buildEpssBatches([...ids, ids[0].toLowerCase()]);
  assert.equal(batches.length, 3);
  assert.equal(batches[0].length, EPSS_BATCH_SIZE);
  assert.equal(batches[2].length, 50);
  assert.equal(batches.flat().length, 250);
});

test("applyKev marks listed alerts and leaves others unlisted", () => {
  const listed = applyKev({ cveId: "CVE-2099-0001" }, kev);
  assert.equal(listed.kevListed, true);
  assert.equal(listed.kevDueDate.toISOString(), "2099-01-31T00:00:00.000Z");
  assert.equal(listed.kevRansomwareKnown, true);

  const notListed = applyKev({ cveId: "CVE-2099-0002" }, kev);
  assert.equal(notListed.kevListed, false);
  assert.equal(notListed.kevDueDate, null);
});

test("applyEpss sets the score or leaves null when there is no match", () => {
  assert.equal(applyEpss({ cveId: "CVE-2099-0001" }, epss).epss, 0.91234);
  assert.equal(applyEpss({ cveId: "CVE-2099-0004" }, epss).epss, null);
  assert.equal(applyEpss({ cveId: "CVE-2099-0004" }, epss).epssDate, null);
});

test("apply functions return new objects and do not mutate input", () => {
  const original = { cveId: "CVE-2099-0001" };
  const updated = applyKev(applyEpss(original, epss), kev);
  assert.equal(original.kevListed, undefined);
  assert.equal(original.epss, undefined);
  assert.equal(updated.epss, 0.91234);
  assert.equal(updated.kevListed, true);
});

test("null-safe on malformed responses", () => {
  assert.equal(parseKevCatalog(null).size, 0);
  assert.equal(parseEpssResponse(undefined).size, 0);
});
