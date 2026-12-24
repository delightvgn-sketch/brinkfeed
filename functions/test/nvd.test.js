import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  stripHtml,
  parseNvdDate,
  pickCvss,
  parseCpe,
  parseNvdResponse,
  normalizeCve,
  MAX_SUMMARY,
  MAX_REFERENCES,
} from "../src/ingest/nvd.js";

const fixture = JSON.parse(
  readFileSync(new URL("./fixtures/nvd-sample.json", import.meta.url), "utf8")
);
const alerts = parseNvdResponse(fixture);
const byId = Object.fromEntries(alerts.map((a) => [a.alertId, a]));

test("parses every fixture item with a CVE ID", () => {
  assert.equal(alerts.length, 3);
  assert.deepEqual(alerts.map((a) => a.alertId).sort(), ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"]);
});

test("CVSS 3.1 is preferred and keeps version and vector", () => {
  const a = byId["CVE-2099-0001"];
  assert.deepEqual(a.cvss, {
    score: 9.8,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    version: "3.1",
  });
});

test("falls back to CVSS 2.0 when no 3.x metrics exist", () => {
  assert.equal(byId["CVE-2099-0002"].cvss.version, "2.0");
  assert.equal(byId["CVE-2099-0002"].cvss.score, 5.0);
});

test("CVSS is null when NVD has not analyzed the CVE yet", () => {
  assert.equal(byId["CVE-2099-0003"].cvss, null);
});

test("dates without a timezone are treated as UTC", () => {
  assert.equal(byId["CVE-2099-0003"].publishedAt.toISOString(), "2099-03-05T00:00:00.000Z");
  assert.equal(byId["CVE-2099-0001"].updatedAt.toISOString(), "2099-01-03T09:30:00.000Z");
});

test("vendors and products are lowercase, unique, and skip non-vulnerable matches", () => {
  const a = byId["CVE-2099-0001"];
  assert.deepEqual(a.vendors, ["examplevendor"]);
  assert.deepEqual(a.products, ["exampleos", "examplebrowser"].sort());
  assert.ok(!a.vendors.includes("othervendor"));
});

test("only the English description is used, with HTML removed and whitespace collapsed", () => {
  const a = byId["CVE-2099-0001"];
  assert.equal(a.summary.startsWith("Example browser"), true);
  assert.ok(!a.summary.includes("<b>"));
  assert.ok(!a.summary.includes("  "));
});

test("exploitPublic is true only when a reference carries the Exploit tag", () => {
  assert.equal(byId["CVE-2099-0001"].exploitPublic, true);
  assert.equal(byId["CVE-2099-0002"].exploitPublic, false);
});

test("CWE list keeps real CWE IDs and drops NVD placeholders", () => {
  assert.deepEqual(byId["CVE-2099-0001"].cwes, ["CWE-79"]);
  assert.deepEqual(byId["CVE-2099-0002"].cwes, []);
});

test("references are unique and capped", () => {
  assert.deepEqual(byId["CVE-2099-0001"].references, [
    "https://example.test/advisory/1",
    "https://example.test/exploit/1",
  ]);
  const many = { cve: { id: "CVE-2099-9999", references: Array.from({ length: 40 }, (_, i) => ({ url: `https://example.test/${i}` })) } };
  assert.equal(normalizeCve(many).references.length, MAX_REFERENCES);
});

test("long summaries are truncated to the spec limit", () => {
  const long = { cve: { id: "CVE-2099-9998", descriptions: [{ lang: "en", value: "x".repeat(5000) }] } };
  assert.equal(normalizeCve(long).summary.length, MAX_SUMMARY);
});

test("items without a CVE ID are skipped", () => {
  assert.equal(normalizeCve({ cve: {} }), null);
  assert.equal(normalizeCve({}), null);
  assert.equal(parseNvdResponse({ vulnerabilities: [{ cve: {} }, { cve: { id: "CVE-2099-0004" } }] }).length, 1);
});

test("every new alert starts in the other category until categorization runs", () => {
  for (const a of alerts) assert.deepEqual(a.categories, ["other"]);
});

test("helpers handle malformed input safely", () => {
  assert.equal(stripHtml(null), "");
  assert.equal(parseNvdDate("not a date"), null);
  assert.equal(parseNvdDate(undefined), null);
  assert.equal(pickCvss(undefined), null);
  assert.equal(parseCpe("not-a-cpe"), null);
  assert.equal(parseCpe("cpe:2.3:a:*:*:*:*:*:*:*:*:*:*:*"), null);
  assert.deepEqual(parseNvdResponse(null), []);
});
